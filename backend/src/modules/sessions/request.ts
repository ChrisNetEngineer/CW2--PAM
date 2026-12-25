import { randomUUID } from 'node:crypto'
import type { Pool, PoolClient } from 'pg'
import type { AppConfig } from '../../config/env.js'
import { accessWindowMessage, accountAccessOpenSql, formatAccessTime } from '../../security/accessWindow.js'
import { targetRegistrationError } from '../../security/targetAllowlist.js'
import { createOpaqueToken, digestToken } from '../../security/tokens.js'
import { writeAuditEvent } from '../audit/write.js'
import { recoverAccountIfNeeded } from '../accounts/recover.js'
import { rotateManagedAccount } from '../accounts/rotate.js'
import { loadPasswordPolicy } from '../../security/passwordPolicy.js'

const MAX_ACTIVE_SESSIONS = 5

type RequestRow = {
  id: string
  username: string
  status: string
  credential_state: string
  safe_id: string
  safe_name: string
  target_name: string
  address: string
  port: number
  protocol: 'SSH' | 'RDP'
  target_enabled: boolean
  host_identity: string | null
  adapter_key: string
  can_connect: boolean
  purpose: string
  access_open: boolean
  access_start: string | Date | null
  access_end: string | Date | null
}

export type RequestedPrivilegedSession = {
  sessionId: string
  ticket: string
  username: string
  targetName: string
  safeName: string
}

async function acquireSessionLease(client: PoolClient, accountId: string, ownerId: string): Promise<string | null> {
  await client.query(`DELETE FROM account_leases WHERE account_id = $1 AND expires_at <= NOW()`, [accountId])
  const leaseId = randomUUID()
  try {
    await client.query(
      `INSERT INTO account_leases (account_id, lease_id, purpose, owner_id, expires_at)
       VALUES ($1, $2, 'session', $3, NOW() + INTERVAL '60 minutes')`,
      [accountId, leaseId, ownerId],
    )
    return leaseId
  } catch (error) {
    if (typeof error === 'object' && error && 'code' in error && error.code === '23505') {
      return null
    }
    throw error
  }
}

async function releaseExpiredRequestedSessions(pool: Pool, accountId: string): Promise<void> {
  const client = await pool.connect()
  try {
    await client.query('BEGIN')
    const expired = await client.query<{ id: string; lease_id: string | null }>(
      `UPDATE sessions
          SET status = 'failed',
              ended_at = NOW(),
              end_reason = 'TICKET_EXPIRED'
        WHERE account_id = $1
          AND status = 'requested'
          AND created_at < NOW() - INTERVAL '60 seconds'
        RETURNING id, lease_id`,
      [accountId],
    )
    for (const session of expired.rows) {
      if (session.lease_id) {
        await client.query(
          `DELETE FROM account_leases WHERE account_id = $1 AND lease_id = $2 AND purpose = 'session'`,
          [accountId, session.lease_id],
        )
      }
    }
    await client.query('COMMIT')
  } catch (error) {
    await client.query('ROLLBACK')
    throw error
  } finally {
    client.release()
  }
}

export async function requestPrivilegedSession(
  pool: Pool,
  config: AppConfig,
  input: {
    accountId: string
    actorId: string
    authSessionId: string
    administrator: boolean
    requestId: string
    sourceIp: string | null
  },
): Promise<
  | { status: 200; session: RequestedPrivilegedSession }
  | { status: 400 | 403 | 404 | 409; message: string }
> {
  const loaded = await pool.query<RequestRow>(
    `SELECT accounts.id, accounts.username, accounts.status, accounts.credential_state,
            accounts.safe_id, safes.name AS safe_name, target_servers.name AS target_name,
            target_servers.address, target_servers.port, target_servers.protocol,
            target_servers.enabled AS target_enabled, target_servers.host_identity,
            platforms.adapter_key, accounts.purpose,
            accounts.access_start, accounts.access_end,
            ${accountAccessOpenSql} AS access_open,
            (
              NOT $2::boolean
              AND (
                COALESCE(safe_members.can_connect, FALSE)
                OR COALESCE(safe_role_grants.can_connect, FALSE)
              )
            ) AS can_connect
       FROM accounts
       JOIN safes ON safes.id = accounts.safe_id
       JOIN target_servers ON target_servers.id = accounts.target_id
       JOIN platforms ON platforms.id = target_servers.platform_id
       JOIN users ON users.id = $3
       LEFT JOIN safe_members
         ON safe_members.safe_id = accounts.safe_id
        AND safe_members.user_id = users.id
       LEFT JOIN safe_role_grants
         ON safe_role_grants.safe_id = accounts.safe_id
        AND safe_role_grants.role_id = users.role_id
      WHERE accounts.id = $1
        AND accounts.status <> 'archived'
        AND safes.status = 'active'`,
    [input.accountId, input.administrator, input.actorId],
  )
  const account = loaded.rows[0]
  if (!account) {
    return { status: 404, message: 'Unknown account.' }
  }
  if (input.administrator) {
    return { status: 403, message: 'Administrators cannot open privileged sessions.' }
  }
  if (!account.can_connect) {
    return { status: 403, message: 'Connect permission is required for this safe.' }
  }
  if (!account.access_open) {
    const denied = await pool.connect()
    try {
      await denied.query('BEGIN')
      await writeAuditEvent(denied, {
        actorId: input.actorId,
        actorType: 'user',
        action: 'session.requested',
        outcome: 'denied',
        requestId: input.requestId,
        sourceIp: input.sourceIp,
        reasonCode: 'OUTSIDE_ACCESS_WINDOW',
        safeId: account.safe_id,
        accountId: account.id,
      })
      await denied.query('COMMIT')
    } catch (error) {
      await denied.query('ROLLBACK')
      throw error
    } finally {
      denied.release()
    }
    return {
      status: 403,
      message: accessWindowMessage(formatAccessTime(account.access_start), formatAccessTime(account.access_end)),
    }
  }
  if (account.status !== 'active' || !account.target_enabled) {
    return { status: 400, message: 'Only an active account on an enabled target can be connected.' }
  }
  if (account.purpose === 'reconcile') {
    return { status: 403, message: 'A reconciliation account cannot be used to open a session.' }
  }
  const sshAccount = account.adapter_key === 'debian_ssh' && account.protocol === 'SSH'
  const xrdpAccount = account.adapter_key === 'debian_xrdp' && account.protocol === 'RDP'
  if (!sshAccount && !xrdpAccount) {
    return { status: 400, message: 'Browser connect is available for Debian SSH and Debian XRDP accounts.' }
  }
  const recovered = await recoverAccountIfNeeded(pool, config, {
    accountId: account.id,
    actorId: input.actorId,
    requestId: input.requestId,
    sourceIp: input.sourceIp,
  })
  if (recovered && recovered.status !== 200) {
    return { status: recovered.status === 404 ? 404 : recovered.status === 409 ? 409 : 400, message: recovered.message }
  }
  if (recovered) {
    const refreshed = await pool.query<{ credential_state: string; host_identity: string | null }>(
      `SELECT accounts.credential_state, target_servers.host_identity
         FROM accounts
         JOIN target_servers ON target_servers.id = accounts.target_id
        WHERE accounts.id = $1`,
      [account.id],
    )
    account.credential_state = refreshed.rows[0]?.credential_state ?? account.credential_state
    account.host_identity = refreshed.rows[0]?.host_identity ?? account.host_identity
  }
  if (account.credential_state !== 'verified') {
    return { status: 400, message: 'Verify the stored password before connecting.' }
  }
  if (!account.host_identity) {
    return { status: 400, message: 'Verify the account so the host fingerprint can be recorded before connecting.' }
  }

  const allowlistError = targetRegistrationError(
    account.address,
    account.port,
    account.protocol,
    config.targetAllowlist,
    config.targetAllowedPorts,
  )
  if (allowlistError) {
    return { status: 400, message: allowlistError }
  }

  await releaseExpiredRequestedSessions(pool, account.id)

  const active = await pool.query<{ total: string }>(
    `SELECT COUNT(*)::text AS total
       FROM sessions
      WHERE user_id = $1
        AND status IN ('requested', 'connecting', 'active')`,
    [input.actorId],
  )
  if (Number(active.rows[0]?.total ?? 0) >= MAX_ACTIVE_SESSIONS) {
    return { status: 409, message: 'Too many privileged sessions are already open.' }
  }

  const leaseClient = await pool.connect()
  let leaseId: string | null = null
  try {
    await leaseClient.query('BEGIN')
    leaseId = await acquireSessionLease(leaseClient, account.id, input.actorId)
    if (!leaseId) {
      await leaseClient.query('ROLLBACK')
      return { status: 409, message: 'This account is already being used by another operation.' }
    }
    await leaseClient.query('COMMIT')
  } catch (error) {
    await leaseClient.query('ROLLBACK')
    throw error
  } finally {
    leaseClient.release()
  }

  const policy = await loadPasswordPolicy(pool)
  if (policy.rotateOnConnect) {
    const rotated = await rotateManagedAccount(pool, config, {
      accountId: account.id,
      actorId: input.actorId,
      requestId: input.requestId,
      sourceIp: input.sourceIp,
      trigger: 'manual',
      leaseAlreadyHeld: true,
    })
    if (rotated.status !== 200) {
      await pool.query(`DELETE FROM account_leases WHERE account_id = $1 AND lease_id = $2`, [account.id, leaseId])
      await recoverAccountIfNeeded(pool, config, {
        accountId: account.id,
        actorId: input.actorId,
        requestId: input.requestId,
        sourceIp: input.sourceIp,
      }).catch(() => undefined)
      return rotated
    }
  }

  const ticket = createOpaqueToken()
  const client = await pool.connect()
  try {
    await client.query('BEGIN')

    const created = await client.query<{ id: string }>(
      `INSERT INTO sessions (account_id, user_id, protocol, status, rotate_after_use, lease_id)
       VALUES ($1, $2, $3, 'requested', $5, $4)
       RETURNING id`,
      [account.id, input.actorId, account.protocol, leaseId, policy.rotateAfterSession],
    )
    const sessionId = created.rows[0]?.id
    if (!sessionId) {
      throw new Error('Privileged session was not created.')
    }

    await client.query(
      `INSERT INTO session_tickets (session_id, user_id, purpose, digest, auth_session_id, expires_at)
       VALUES ($1, $2, 'connect', $3, $4, NOW() + INTERVAL '60 seconds')`,
      [sessionId, input.actorId, digestToken(ticket), input.authSessionId],
    )
    await writeAuditEvent(client, {
      actorId: input.actorId,
      actorType: 'user',
      action: 'session.requested',
      outcome: 'success',
      requestId: input.requestId,
      sourceIp: input.sourceIp,
      reasonCode: null,
      safeId: account.safe_id,
      accountId: account.id,
      sessionId,
    })
    await client.query('COMMIT')
    return {
      status: 200,
      session: {
        sessionId,
        ticket,
        username: account.username,
        targetName: account.target_name,
        safeName: account.safe_name,
      },
    }
  } catch (error) {
    await client.query('ROLLBACK')
    await pool.query(`DELETE FROM account_leases WHERE account_id = $1 AND lease_id = $2`, [account.id, leaseId])
    throw error
  } finally {
    client.release()
  }
}

export async function loadOwnedSession(
  pool: Pool,
  sessionId: string,
  actorId: string,
  administrator: boolean,
): Promise<{
  id: string
  status: string
  username: string
  targetName: string
  protocol: string
} | null> {
  const result = await pool.query<{
    id: string
    status: string
    username: string
    target_name: string
    protocol: string
  }>(
    `SELECT sessions.id, sessions.status,
            COALESCE(accounts.username, 'Deleted account') AS username,
            COALESCE(target_servers.name, 'Deleted target') AS target_name,
            sessions.protocol
       FROM sessions
       LEFT JOIN accounts ON accounts.id = sessions.account_id
       LEFT JOIN target_servers ON target_servers.id = accounts.target_id
      WHERE sessions.id = $1
        AND ($2::boolean OR sessions.user_id = $3)`,
    [sessionId, administrator, actorId],
  )
  const row = result.rows[0]
  if (!row) {
    return null
  }
  return {
    id: row.id,
    status: row.status,
    username: row.username,
    targetName: row.target_name,
    protocol: row.protocol,
  }
}

export async function reconcileInterruptedSessions(pool: Pool): Promise<void> {
  const client = await pool.connect()
  try {
    await client.query('BEGIN')
    const interrupted = await client.query<{ id: string; account_id: string | null; user_id: string; lease_id: string | null }>(
      `UPDATE sessions
          SET status = 'interrupted',
              ended_at = COALESCE(ended_at, NOW()),
              end_reason = 'BACKEND_RESTART'
        WHERE status IN ('requested', 'connecting', 'active', 'closing')
        RETURNING id, account_id, user_id, lease_id`,
    )
    for (const session of interrupted.rows) {
      if (session.lease_id && session.account_id) {
        await client.query(`DELETE FROM account_leases WHERE account_id = $1 AND lease_id = $2 AND purpose = 'session'`, [
          session.account_id,
          session.lease_id,
        ])
      }
      await writeAuditEvent(client, {
        actorId: session.user_id,
        actorType: 'system',
        action: 'session.closed',
        outcome: 'failure',
        requestId: randomUUID(),
        sourceIp: null,
        reasonCode: 'BACKEND_RESTART',
        accountId: session.account_id,
        sessionId: session.id,
      })
    }
    await client.query('COMMIT')
  } catch (error) {
    await client.query('ROLLBACK')
    throw error
  } finally {
    client.release()
  }
}
