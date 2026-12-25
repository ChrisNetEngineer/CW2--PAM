import { randomUUID } from 'node:crypto'
import type { Pool, PoolClient } from 'pg'
import { resetDebianPasswordWithReconcile } from '../../adapters/debianReconcile.js'
import { verifyDebianSshPassword } from '../../adapters/debianSsh.js'
import type { AppConfig } from '../../config/env.js'
import { generateRotatedPassword } from '../../security/password.js'
import { loadPasswordPolicy } from '../../security/passwordPolicy.js'
import { targetRegistrationError } from '../../security/targetAllowlist.js'
import { decryptCredential, encryptCredential } from '../../security/vault.js'
import { writeAuditEvent } from '../audit/write.js'
import { accountNeedsRecovery, recoverAccountIfNeeded } from './recover.js'

type ReconcileAccountRow = {
  id: string
  username: string
  status: string
  purpose: string
  credential_state: string
  safe_id: string
  address: string
  target_enabled: boolean
  credential_id: string | null
  version: number | null
  key_id: string | null
  ciphertext: Buffer | null
  nonce: Buffer | null
  auth_tag: Buffer | null
}

type SiblingRow = {
  id: string
  credential_id: string | null
}

export type ReconcileAccountResult =
  | { status: 200; message: string }
  | { status: 400 | 404 | 409; message: string }

async function acquireLease(
  client: PoolClient,
  accountId: string,
  ownerId: string,
): Promise<string | null> {
  await client.query(`DELETE FROM account_leases WHERE account_id = $1 AND expires_at <= NOW()`, [accountId])
  const leaseId = randomUUID()
  try {
    await client.query(
      `INSERT INTO account_leases (account_id, lease_id, purpose, owner_id, expires_at)
       VALUES ($1, $2, 'recover', $3, NOW() + INTERVAL '120 seconds')`,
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

async function loadAccount(pool: Pool, accountId: string): Promise<ReconcileAccountRow | null> {
  const loaded = await pool.query<ReconcileAccountRow>(
    `SELECT accounts.id, accounts.username, accounts.status, accounts.purpose, accounts.credential_state,
            accounts.safe_id, target_servers.address, target_servers.enabled AS target_enabled,
            credentials.id AS credential_id, credentials.version, credentials.key_id,
            credentials.ciphertext, credentials.nonce, credentials.auth_tag
       FROM accounts
       JOIN target_servers ON target_servers.id = accounts.target_id
       LEFT JOIN credentials ON credentials.id = accounts.current_credential_id
      WHERE accounts.id = $1
        AND accounts.status <> 'archived'`,
    [accountId],
  )
  return loaded.rows[0] ?? null
}

async function loadReconcileAccount(pool: Pool, address: string): Promise<ReconcileAccountRow | null> {
  const loaded = await pool.query<ReconcileAccountRow>(
    `SELECT accounts.id, accounts.username, accounts.status, accounts.purpose, accounts.credential_state,
            accounts.safe_id, target_servers.address, target_servers.enabled AS target_enabled,
            credentials.id AS credential_id, credentials.version, credentials.key_id,
            credentials.ciphertext, credentials.nonce, credentials.auth_tag
       FROM accounts
       JOIN target_servers ON target_servers.id = accounts.target_id
       LEFT JOIN credentials ON credentials.id = accounts.current_credential_id
      WHERE target_servers.address = $1
        AND target_servers.protocol = 'SSH'
        AND accounts.purpose = 'reconcile'
        AND accounts.status = 'active'
      ORDER BY accounts.updated_at DESC
      LIMIT 1`,
    [address],
  )
  return loaded.rows[0] ?? null
}

async function loadSiblings(pool: Pool, address: string, username: string): Promise<SiblingRow[]> {
  const loaded = await pool.query<SiblingRow>(
    `SELECT accounts.id, accounts.current_credential_id AS credential_id
       FROM accounts
       JOIN target_servers ON target_servers.id = accounts.target_id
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

export async function reconcileAccountAvailable(pool: Pool, address: string): Promise<boolean> {
  const account = await loadReconcileAccount(pool, address)
  return Boolean(account && account.credential_state === 'verified' && account.credential_id)
}

export async function reconcileManagedAccount(
  pool: Pool,
  config: AppConfig,
  input: {
    accountId: string
    actorId: string
    requestId: string
    sourceIp: string | null
  },
): Promise<ReconcileAccountResult> {
  let account = await loadAccount(pool, input.accountId)
  if (!account) {
    return { status: 404, message: 'Unknown account.' }
  }
  if (account.purpose !== 'managed') {
    return { status: 400, message: 'A reconciliation account cannot be reconciled.' }
  }
  if (account.status !== 'active' || !account.target_enabled) {
    return { status: 400, message: 'Only an active account on an enabled target can be reconciled.' }
  }
  const recovered = await recoverAccountIfNeeded(pool, config, {
    accountId: account.id,
    actorId: input.actorId,
    requestId: input.requestId,
    sourceIp: input.sourceIp,
  })
  account = await loadAccount(pool, input.accountId)
  if (!account) {
    return { status: 404, message: 'Unknown account.' }
  }
  if (recovered?.status === 200) {
    return recovered
  }
  if (!(await accountNeedsRecovery(pool, account.id)) && account.credential_state === 'verified') {
    return { status: 400, message: 'This account does not need reconciliation.' }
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

  const reconcileAccount = await loadReconcileAccount(pool, account.address)
  if (
    !reconcileAccount ||
    !reconcileAccount.credential_id ||
    reconcileAccount.version === null ||
    !reconcileAccount.key_id ||
    !reconcileAccount.ciphertext ||
    !reconcileAccount.nonce ||
    !reconcileAccount.auth_tag
  ) {
    return { status: 400, message: 'Enrol and verify a reconciliation account for this server first.' }
  }
  if (reconcileAccount.credential_state !== 'verified') {
    return { status: 400, message: 'Verify the reconciliation account before using it.' }
  }
  if (reconcileAccount.key_id !== config.vault.keyId) {
    return { status: 400, message: 'The stored credential cannot be decrypted with the current vault key.' }
  }
  if (reconcileAccount.username === account.username) {
    return { status: 400, message: 'The reconciliation account cannot reset its own password this way.' }
  }

  const siblings = await loadSiblings(pool, account.address, account.username)
  const leaseIds = [account.id, reconcileAccount.id, ...siblings.map((sibling) => sibling.id)]
  const uniqueLeaseIds = [...new Set(leaseIds)]
  const ownedLeases: Array<{ accountId: string; leaseId: string }> = []
  for (const leaseAccountId of uniqueLeaseIds) {
    const client = await pool.connect()
    try {
      await client.query('BEGIN')
      const leaseId = await acquireLease(client, leaseAccountId, input.actorId)
      if (!leaseId) {
        await client.query('ROLLBACK')
        for (const lease of ownedLeases) {
          await pool.query(`DELETE FROM account_leases WHERE account_id = $1 AND lease_id = $2`, [
            lease.accountId,
            lease.leaseId,
          ])
        }
        return { status: 409, message: 'This account is already being used by another operation.' }
      }
      ownedLeases.push({ accountId: leaseAccountId, leaseId })
      await client.query('COMMIT')
    } catch (error) {
      await client.query('ROLLBACK')
      throw error
    } finally {
      client.release()
    }
  }

  const jobClient = await pool.connect()
  let jobId: string | null = null
  try {
    await jobClient.query('BEGIN')
    const job = await jobClient.query<{ id: string }>(
      `INSERT INTO rotation_jobs (account_id, requested_by, trigger, status, started_at)
       VALUES ($1, $2, 'reconcile', 'running', NOW())
       RETURNING id`,
      [account.id, input.actorId],
    )
    jobId = job.rows[0]?.id ?? null
    await jobClient.query('COMMIT')
  } catch (error) {
    await jobClient.query('ROLLBACK')
    throw error
  } finally {
    jobClient.release()
  }

  let reconcilePassword = ''
  let newPassword = ''
  try {
    reconcilePassword = decryptCredential(config.vault.key, reconcileAccount.id, reconcileAccount.version, {
      keyId: reconcileAccount.key_id,
      nonce: reconcileAccount.nonce,
      ciphertext: reconcileAccount.ciphertext,
      authTag: reconcileAccount.auth_tag,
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
      await pendingClient.query('COMMIT')
    } catch (error) {
      await pendingClient.query('ROLLBACK')
      throw error
    } finally {
      pendingClient.release()
    }

    const expectedHostIdentity = await sshHostIdentity(pool, account.address)
    const reset = await resetDebianPasswordWithReconcile({
      address: account.address,
      reconcileUsername: reconcileAccount.username,
      reconcilePassword,
      targetUsername: account.username,
      newPassword,
      expectedHostIdentity,
    })
    reconcilePassword = ''

    if (reset.outcome !== 'VERIFIED') {
      const failClient = await pool.connect()
      try {
        await failClient.query('BEGIN')
        for (const sibling of siblings) {
          await failClient.query(
            `UPDATE accounts
                SET credential_state = 'unknown',
                    updated_at = NOW()
              WHERE id = $1`,
            [sibling.id],
          )
        }
        if (jobId) {
          await failClient.query(
            `UPDATE rotation_jobs
                SET status = 'needs_recovery',
                    error_code = $2,
                    finished_at = NOW(),
                    updated_at = NOW()
              WHERE id = $1`,
            [jobId, reset.outcome],
          )
        }
        await writeAuditEvent(failClient, {
          actorId: input.actorId,
          actorType: 'user',
          action: 'account.reconcile',
          outcome: 'failure',
          requestId: input.requestId,
          sourceIp: input.sourceIp,
          reasonCode: reset.outcome,
          safeId: account.safe_id,
          accountId: account.id,
          jobId,
        })
        await failClient.query('COMMIT')
      } catch (error) {
        await failClient.query('ROLLBACK')
        throw error
      } finally {
        failClient.release()
      }
      return { status: 409, message: 'The reconciliation account could not reset the password.' }
    }

    const verified = await verifyDebianSshPassword({
      address: account.address,
      port: 22,
      username: account.username,
      password: newPassword,
      expectedHostIdentity,
    })

    const finishClient = await pool.connect()
    try {
      await finishClient.query('BEGIN')
      for (const sibling of siblings) {
        const pendingId = pendingIds.get(sibling.id)
        if (!pendingId) {
          throw new Error('Reconciled credential is missing.')
        }
        if (sibling.credential_id) {
          await finishClient.query(
            `UPDATE credentials
                SET state = 'retired',
                    retired_at = NOW()
              WHERE id = $1`,
            [sibling.credential_id],
          )
        }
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
          [sibling.id, pendingId, verified.outcome === 'VERIFIED' ? 'verified' : 'unknown'],
        )
      }
      if (verified.outcome !== 'VERIFIED') {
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
          actorType: 'user',
          action: 'account.reconcile',
          outcome: 'failure',
          requestId: input.requestId,
          sourceIp: input.sourceIp,
          reasonCode: 'VERIFY_FAILED',
          safeId: account.safe_id,
          accountId: account.id,
          jobId,
        })
        await finishClient.query('COMMIT')
        return { status: 409, message: 'The reset password could not be verified.' }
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
        actorType: 'user',
        action: 'account.reconcile',
        outcome: 'success',
        requestId: input.requestId,
        sourceIp: input.sourceIp,
        reasonCode: 'RECONCILED',
        safeId: account.safe_id,
        accountId: account.id,
        jobId,
      })
      await finishClient.query('COMMIT')
    } catch (error) {
      await finishClient.query('ROLLBACK')
      throw error
    } finally {
      finishClient.release()
    }

    return { status: 200, message: 'The password was reset by the reconciliation account. The account is verified again.' }
  } catch (error) {
    if (jobId) {
      await pool.query(
        `UPDATE rotation_jobs
            SET status = 'needs_recovery',
                error_code = 'RECONCILE_INTERRUPTED',
                finished_at = NOW(),
                updated_at = NOW()
          WHERE id = $1
            AND status = 'running'`,
        [jobId],
      )
    }
    throw error
  } finally {
    reconcilePassword = ''
    newPassword = ''
    for (const lease of ownedLeases) {
      await pool.query(`DELETE FROM account_leases WHERE account_id = $1 AND lease_id = $2`, [lease.accountId, lease.leaseId])
    }
  }
}
