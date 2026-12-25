import { randomUUID } from 'node:crypto'
import type { Pool, PoolClient } from 'pg'
import { changeDebianPassword } from '../../adapters/debianPassword.js'
import { verifyDebianSshPassword } from '../../adapters/debianSsh.js'
import { verifyDebianXrdpPassword } from '../../adapters/debianXrdp.js'
import type { AppConfig } from '../../config/env.js'
import { targetRegistrationError } from '../../security/targetAllowlist.js'
import { generateRotatedPassword } from '../../security/password.js'
import { loadPasswordPolicy } from '../../security/passwordPolicy.js'
import { decryptCredential, encryptCredential } from '../../security/vault.js'
import { writeAuditEvent } from '../audit/write.js'
import { recoverAccountIfNeeded } from './recover.js'

type RotateTrigger = 'manual' | 'post_session' | 'scheduled'

type RotateAccountRow = {
  id: string
  username: string
  status: string
  credential_state: string
  safe_id: string
  target_id: string
  address: string
  port: number
  protocol: 'SSH' | 'RDP'
  target_enabled: boolean
  host_identity: string | null
  adapter_key: string
  credential_id: string | null
  version: number | null
  key_id: string | null
  ciphertext: Buffer | null
  nonce: Buffer | null
  auth_tag: Buffer | null
}

export type RotateAccountResult =
  | { status: 200 }
  | { status: 400 | 404 | 409; message: string }

async function acquireRotateLease(client: PoolClient, accountId: string, ownerId: string | null): Promise<string | null> {
  await client.query(`DELETE FROM account_leases WHERE account_id = $1 AND expires_at <= NOW()`, [accountId])
  const leaseId = randomUUID()
  try {
    await client.query(
      `INSERT INTO account_leases (account_id, lease_id, purpose, owner_id, expires_at)
       VALUES ($1, $2, 'rotate', $3, NOW() + INTERVAL '90 seconds')`,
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

async function loadAccount(pool: Pool, accountId: string): Promise<RotateAccountRow | null> {
  const loaded = await pool.query<RotateAccountRow>(
    `SELECT accounts.id, accounts.username, accounts.status, accounts.credential_state, accounts.safe_id,
            accounts.target_id, target_servers.address, target_servers.port, target_servers.protocol,
            target_servers.enabled AS target_enabled, target_servers.host_identity, platforms.adapter_key,
            credentials.id AS credential_id, credentials.version, credentials.key_id,
            credentials.ciphertext, credentials.nonce, credentials.auth_tag
       FROM accounts
       JOIN target_servers ON target_servers.id = accounts.target_id
       JOIN platforms ON platforms.id = target_servers.platform_id
       LEFT JOIN credentials ON credentials.id = accounts.current_credential_id
      WHERE accounts.id = $1
        AND accounts.status <> 'archived'`,
    [accountId],
  )
  return loaded.rows[0] ?? null
}

async function loadSiblingAccounts(pool: Pool, address: string, username: string): Promise<RotateAccountRow[]> {
  const loaded = await pool.query<RotateAccountRow>(
    `SELECT accounts.id, accounts.username, accounts.status, accounts.credential_state, accounts.safe_id,
            accounts.target_id, target_servers.address, target_servers.port, target_servers.protocol,
            target_servers.enabled AS target_enabled, target_servers.host_identity, platforms.adapter_key,
            credentials.id AS credential_id, credentials.version, credentials.key_id,
            credentials.ciphertext, credentials.nonce, credentials.auth_tag
       FROM accounts
       JOIN target_servers ON target_servers.id = accounts.target_id
       JOIN platforms ON platforms.id = target_servers.platform_id
       LEFT JOIN credentials ON credentials.id = accounts.current_credential_id
      WHERE target_servers.address = $1
        AND accounts.username = $2
        AND accounts.purpose = 'managed'
        AND accounts.status <> 'archived'
      ORDER BY accounts.id`,
    [address, username],
  )
  return loaded.rows
}

async function sshHostIdentity(pool: Pool, address: string): Promise<string | null> {
  const result = await pool.query<{ host_identity: string | null }>(
    `SELECT host_identity
       FROM target_servers
      WHERE address = $1
        AND protocol = 'SSH'
        AND port = 22
      ORDER BY updated_at DESC
      LIMIT 1`,
    [address],
  )
  return result.rows[0]?.host_identity ?? null
}

async function nextCredentialVersion(client: PoolClient, accountId: string): Promise<number> {
  const result = await client.query<{ version: number | null }>(
    `SELECT MAX(version) AS version FROM credentials WHERE account_id = $1`,
    [accountId],
  )
  return (result.rows[0]?.version ?? 0) + 1
}

async function verifyAccountPassword(
  account: RotateAccountRow,
  password: string,
): Promise<{ outcome: string; hostIdentity: string | null }> {
  if (account.adapter_key === 'debian_ssh' && account.protocol === 'SSH') {
    return verifyDebianSshPassword({
      address: account.address,
      port: account.port,
      username: account.username,
      password,
      expectedHostIdentity: account.host_identity,
    })
  }
  return verifyDebianXrdpPassword({
    address: account.address,
    port: account.port,
    username: account.username,
    password,
    expectedHostIdentity: account.host_identity,
  })
}

export async function rotateManagedAccount(
  pool: Pool,
  config: AppConfig,
  input: {
    accountId: string
    actorId: string | null
    requestId: string
    sourceIp: string | null
    trigger: RotateTrigger
    sessionId?: string | null
    leaseAlreadyHeld?: boolean
  },
): Promise<RotateAccountResult> {
  let account = await loadAccount(pool, input.accountId)
  if (!account) {
    return { status: 404, message: 'Unknown account.' }
  }
  if (account.status !== 'active' || !account.target_enabled) {
    return { status: 400, message: 'Only an active account on an enabled target can be rotated.' }
  }
  if (!input.leaseAlreadyHeld) {
    const recovered = await recoverAccountIfNeeded(pool, config, {
      accountId: account.id,
      actorId: input.actorId,
      requestId: input.requestId,
      sourceIp: input.sourceIp,
    })
    if (recovered && recovered.status !== 200) {
      return recovered
    }
    if (recovered) {
      account = await loadAccount(pool, input.accountId)
      if (!account) {
        return { status: 404, message: 'Unknown account.' }
      }
    }
  }
  if (
    !account.credential_id ||
    account.version === null ||
    !account.key_id ||
    !account.ciphertext ||
    !account.nonce ||
    !account.auth_tag
  ) {
    return { status: 400, message: 'The account has no current credential.' }
  }
  if (account.key_id !== config.vault.keyId) {
    return { status: 400, message: 'The stored credential cannot be decrypted with the current vault key.' }
  }

  const allowlistError = targetRegistrationError(
    account.address,
    22,
    'SSH',
    config.targetAllowlist,
    config.targetAllowedPorts,
  )
  if (allowlistError) {
    return { status: 400, message: allowlistError }
  }

  const siblings = await loadSiblingAccounts(pool, account.address, account.username)
  const ownedLeases: Array<{ accountId: string; leaseId: string }> = []

  if (!input.leaseAlreadyHeld) {
    const client = await pool.connect()
    try {
      await client.query('BEGIN')
      const leaseId = await acquireRotateLease(client, account.id, input.actorId)
      if (!leaseId) {
        await client.query('ROLLBACK')
        return { status: 409, message: 'This account is already being used by another operation.' }
      }
      ownedLeases.push({ accountId: account.id, leaseId })
      await client.query('COMMIT')
    } catch (error) {
      await client.query('ROLLBACK')
      throw error
    } finally {
      client.release()
    }
  }

  for (const sibling of siblings) {
    if (sibling.id === account.id) {
      continue
    }
    const client = await pool.connect()
    try {
      await client.query('BEGIN')
      const leaseId = await acquireRotateLease(client, sibling.id, input.actorId)
      if (leaseId) {
        ownedLeases.push({ accountId: sibling.id, leaseId })
        await client.query('COMMIT')
      } else {
        await client.query('ROLLBACK')
        const live = await pool.query<{ purpose: string }>(
          `SELECT purpose FROM account_leases WHERE account_id = $1 AND expires_at > NOW()`,
          [sibling.id],
        )
        if (live.rows[0]?.purpose !== 'session') {
          for (const lease of ownedLeases) {
            await pool.query(`DELETE FROM account_leases WHERE account_id = $1 AND lease_id = $2`, [
              lease.accountId,
              lease.leaseId,
            ])
          }
          return { status: 409, message: 'This account is already being used by another operation.' }
        }
      }
    } catch (error) {
      await client.query('ROLLBACK')
      throw error
    } finally {
      client.release()
    }
  }

  let currentPassword = ''
  let newPassword = ''
  const jobClient = await pool.connect()
  let jobId: string | null = null
  try {
    await jobClient.query('BEGIN')
    const job = await jobClient.query<{ id: string }>(
      `INSERT INTO rotation_jobs (account_id, requested_by, trigger, status, started_at)
       VALUES ($1, $2, $3, 'running', NOW())
       RETURNING id`,
      [account.id, input.actorId, input.trigger],
    )
    jobId = job.rows[0]?.id ?? null
    await jobClient.query('COMMIT')
  } catch (error) {
    await jobClient.query('ROLLBACK')
    throw error
  } finally {
    jobClient.release()
  }

  try {
    currentPassword = decryptCredential(config.vault.key, account.id, account.version, {
      keyId: account.key_id,
      nonce: account.nonce,
      ciphertext: account.ciphertext,
      authTag: account.auth_tag,
    })
    newPassword = generateRotatedPassword(await loadPasswordPolicy(pool))

    const pendingIds = new Map<string, string>()
    const pendingClient = await pool.connect()
    try {
      await pendingClient.query('BEGIN')
      for (const sibling of siblings) {
        await pendingClient.query(
          `UPDATE credentials
              SET state = 'rejected',
                  retired_at = NOW()
            WHERE account_id = $1
              AND state = 'pending'`,
          [sibling.id],
        )
        const version = await nextCredentialVersion(pendingClient, sibling.id)
        const encrypted = encryptCredential(config.vault.key, config.vault.keyId, sibling.id, version, newPassword)
        const inserted = await pendingClient.query<{ id: string }>(
          `INSERT INTO credentials (
             account_id, version, key_id, ciphertext, nonce, auth_tag, state
           ) VALUES ($1, $2, $3, $4, $5, $6, 'pending')
           RETURNING id`,
          [sibling.id, version, encrypted.keyId, encrypted.ciphertext, encrypted.nonce, encrypted.authTag],
        )
        const pendingId = inserted.rows[0]?.id
        if (!pendingId) {
          throw new Error('Pending credential insert returned no row.')
        }
        pendingIds.set(sibling.id, pendingId)
        await pendingClient.query(
          `UPDATE accounts
              SET credential_state = 'rotation_pending',
                  updated_at = NOW()
            WHERE id = $1`,
          [sibling.id],
        )
      }
      if (jobId) {
        await pendingClient.query(`UPDATE rotation_jobs SET status = 'verifying', pending_credential_id = $2, updated_at = NOW() WHERE id = $1`, [
          jobId,
          pendingIds.get(account.id) ?? null,
        ])
      }
      await pendingClient.query('COMMIT')
    } catch (error) {
      await pendingClient.query('ROLLBACK')
      throw error
    } finally {
      pendingClient.release()
    }

    const expectedHostIdentity = await sshHostIdentity(pool, account.address)
    const changed = await changeDebianPassword({
      address: account.address,
      username: account.username,
      currentPassword,
      newPassword,
      expectedHostIdentity,
    })
    currentPassword = ''

    if (changed.outcome !== 'VERIFIED') {
      const uncertain =
        changed.outcome === 'TIMEOUT' || changed.outcome === 'UNREACHABLE' || changed.outcome === 'UNKNOWN'
      const failClient = await pool.connect()
      try {
        await failClient.query('BEGIN')
        for (const sibling of siblings) {
          if (!uncertain) {
            await failClient.query(
              `UPDATE credentials
                  SET state = 'rejected',
                      retired_at = NOW()
                WHERE account_id = $1
                  AND state = 'pending'`,
              [sibling.id],
            )
          }
          await failClient.query(
            `UPDATE accounts
                SET credential_state = CASE
                      WHEN $2::boolean THEN 'unknown'
                      WHEN credential_state = 'rotation_pending' THEN 'verified'
                      ELSE credential_state
                    END,
                    updated_at = NOW()
              WHERE id = $1`,
            [sibling.id, uncertain || changed.outcome === 'AUTH_REJECTED'],
          )
        }
        if (jobId) {
          await failClient.query(
            `UPDATE rotation_jobs
                SET status = $3,
                    error_code = $2,
                    finished_at = NOW(),
                    updated_at = NOW()
              WHERE id = $1`,
            [jobId, changed.outcome, uncertain || changed.outcome === 'AUTH_REJECTED' ? 'needs_recovery' : 'failed'],
          )
        }
        await writeAuditEvent(failClient, {
          actorId: input.actorId,
          actorType: input.actorId ? 'user' : 'system',
          action: 'account.rotate',
          outcome: 'failure',
          requestId: input.requestId,
          sourceIp: input.sourceIp,
          reasonCode: changed.outcome,
          safeId: account.safe_id,
          accountId: account.id,
          sessionId: input.sessionId ?? null,
          jobId,
        })
        await failClient.query('COMMIT')
      } catch (error) {
        await failClient.query('ROLLBACK')
        throw error
      } finally {
        failClient.release()
      }
      return {
        status: 409,
        message: uncertain || changed.outcome === 'AUTH_REJECTED'
          ? 'The target password could not be changed.'
          : 'The target password could not be changed.',
      }
    }

    let verifiedAll = true
    if (input.trigger === 'post_session') {
      const verified = await verifyDebianSshPassword({
        address: account.address,
        port: 22,
        username: account.username,
        password: newPassword,
        expectedHostIdentity: expectedHostIdentity,
      })
      verifiedAll = verified.outcome === 'VERIFIED'
    } else {
      for (const sibling of siblings) {
        const verified = await verifyAccountPassword(sibling, newPassword)
        if (verified.outcome !== 'VERIFIED') {
          verifiedAll = false
        }
      }
    }

    const finishClient = await pool.connect()
    try {
      await finishClient.query('BEGIN')
      for (const sibling of siblings) {
        const pendingId = pendingIds.get(sibling.id)
        if (!pendingId || !sibling.credential_id) {
          throw new Error('Rotated credential is missing.')
        }
        await finishClient.query(
          `UPDATE credentials
              SET state = 'retired',
                  retired_at = NOW()
            WHERE id = $1`,
          [sibling.credential_id],
        )
        await finishClient.query(
          `UPDATE credentials
              SET state = 'current',
                  activated_at = NOW()
            WHERE id = $1`,
          [pendingId],
        )
        await finishClient.query(
          `UPDATE accounts
              SET current_credential_id = $2,
                  credential_state = $3::varchar,
                  last_verified_at = CASE WHEN $3::varchar = 'verified' THEN NOW() ELSE last_verified_at END,
                  last_rotated_at = NOW(),
                  next_rotation_at = NOW() + make_interval(secs => COALESCE(
                    (
                      SELECT platforms.rotation_interval_seconds
                        FROM target_servers
                        JOIN platforms ON platforms.id = target_servers.platform_id
                       WHERE target_servers.id = accounts.target_id
                    ),
                    2592000
                  )),
                  updated_at = NOW()
            WHERE id = $1`,
          [sibling.id, pendingId, verifiedAll ? 'verified' : 'unknown'],
        )
      }

      if (!verifiedAll) {
        if (jobId) {
          await finishClient.query(
            `UPDATE rotation_jobs
                SET status = 'needs_recovery',
                    error_code = 'VERIFY_FAILED',
                    finished_at = NOW(),
                    updated_at = NOW()
              WHERE id = $1`,
            [jobId],
          )
        }
        await writeAuditEvent(finishClient, {
          actorId: input.actorId,
          actorType: input.actorId ? 'user' : 'system',
          action: 'account.rotate',
          outcome: 'failure',
          requestId: input.requestId,
          sourceIp: input.sourceIp,
          reasonCode: 'VERIFY_FAILED',
          safeId: account.safe_id,
          accountId: account.id,
          sessionId: input.sessionId ?? null,
          jobId,
        })
        await finishClient.query('COMMIT')
        return { status: 409, message: 'The new password could not be verified.' }
      }
      if (jobId) {
        await finishClient.query(
          `UPDATE rotation_jobs
              SET status = 'succeeded',
                  finished_at = NOW(),
                  updated_at = NOW()
            WHERE id = $1`,
          [jobId],
        )
      }
      await writeAuditEvent(finishClient, {
        actorId: input.actorId,
        actorType: input.actorId ? 'user' : 'system',
        action: 'account.rotate',
        outcome: 'success',
        requestId: input.requestId,
        sourceIp: input.sourceIp,
        reasonCode: input.trigger,
        safeId: account.safe_id,
        accountId: account.id,
        sessionId: input.sessionId ?? null,
        jobId,
      })
      await finishClient.query('COMMIT')
    } catch (error) {
      await finishClient.query('ROLLBACK')
      throw error
    } finally {
      finishClient.release()
    }

    return { status: 200 }
  } catch (error) {
    if (jobId) {
      await pool.query(
        `UPDATE rotation_jobs
            SET status = 'needs_recovery',
                error_code = 'ROTATE_INTERRUPTED',
                finished_at = NOW(),
                updated_at = NOW()
          WHERE id = $1
            AND status IN ('running', 'verifying')`,
        [jobId],
      )
    }
    throw error
  } finally {
    currentPassword = ''
    newPassword = ''
    for (const lease of ownedLeases) {
      await pool.query(`DELETE FROM account_leases WHERE account_id = $1 AND lease_id = $2`, [lease.accountId, lease.leaseId])
    }
  }
}
