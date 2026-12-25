import { randomUUID } from 'node:crypto'
import type { Pool, PoolClient } from 'pg'
import { verifyDebianSshPassword, type SshVerifyOutcome } from '../../adapters/debianSsh.js'
import type { AppConfig } from '../../config/env.js'
import { targetRegistrationError } from '../../security/targetAllowlist.js'
import { decryptCredential, encryptCredential } from '../../security/vault.js'
import { writeAuditEvent } from '../audit/write.js'

type RecoverAccountRow = {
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
}

type CredentialCandidate = {
  id: string
  account_id: string
  version: number
  key_id: string
  ciphertext: Buffer
  nonce: Buffer
  auth_tag: Buffer
  state: string
}

type RecoverResult =
  | { status: 200; message: string }
  | { status: 400 | 404 | 409; message: string }

const probeMessage: Record<Exclude<SshVerifyOutcome, 'VERIFIED' | 'AUTH_REJECTED'>, string> = {
  UNREACHABLE: 'The target could not be reached.',
  HOST_IDENTITY_ERROR: 'The target host identity does not match the recorded fingerprint.',
  TIMEOUT: 'The target did not respond in time.',
  UNKNOWN: 'Recovery could not be completed.',
}

export async function accountNeedsRecovery(pool: Pool, accountId: string): Promise<boolean> {
  const result = await pool.query<{ needed: boolean }>(
    `SELECT (
        accounts.credential_state IN ('unknown', 'rotation_pending')
        OR EXISTS (
          SELECT 1 FROM credentials
           WHERE credentials.account_id = accounts.id
             AND credentials.state = 'pending'
        )
        OR (
          SELECT rotation_jobs.status
            FROM rotation_jobs
           WHERE rotation_jobs.account_id = accounts.id
           ORDER BY rotation_jobs.created_at DESC
           LIMIT 1
        ) = 'needs_recovery'
      ) AS needed
       FROM accounts
      WHERE accounts.id = $1`,
    [accountId],
  )
  return Boolean(result.rows[0]?.needed)
}

async function acquireRecoverLease(client: PoolClient, accountId: string, ownerId: string | null): Promise<string | null> {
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

async function loadAccount(pool: Pool, accountId: string): Promise<RecoverAccountRow | null> {
  const loaded = await pool.query<RecoverAccountRow>(
    `SELECT accounts.id, accounts.username, accounts.status, accounts.credential_state, accounts.safe_id,
            accounts.target_id, target_servers.address, target_servers.port, target_servers.protocol,
            target_servers.enabled AS target_enabled, target_servers.host_identity, platforms.adapter_key,
            accounts.current_credential_id AS credential_id
       FROM accounts
       JOIN target_servers ON target_servers.id = accounts.target_id
       JOIN platforms ON platforms.id = target_servers.platform_id
      WHERE accounts.id = $1
        AND accounts.status <> 'archived'`,
    [accountId],
  )
  return loaded.rows[0] ?? null
}

async function loadSiblingAccounts(pool: Pool, address: string, username: string): Promise<RecoverAccountRow[]> {
  const loaded = await pool.query<RecoverAccountRow>(
    `SELECT accounts.id, accounts.username, accounts.status, accounts.credential_state, accounts.safe_id,
            accounts.target_id, target_servers.address, target_servers.port, target_servers.protocol,
            target_servers.enabled AS target_enabled, target_servers.host_identity, platforms.adapter_key,
            accounts.current_credential_id AS credential_id
       FROM accounts
       JOIN target_servers ON target_servers.id = accounts.target_id
       JOIN platforms ON platforms.id = target_servers.platform_id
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

async function loadCandidates(db: Pool | PoolClient, accountId: string): Promise<CredentialCandidate[]> {
  const loaded = await db.query<CredentialCandidate>(
    `SELECT id, account_id, version, key_id, ciphertext, nonce, auth_tag, state
       FROM credentials
      WHERE account_id = $1
        AND state IN ('current', 'pending', 'retired', 'rejected')
      ORDER BY
        CASE state
          WHEN 'pending' THEN 0
          WHEN 'current' THEN 1
          WHEN 'retired' THEN 2
          ELSE 3
        END,
        version DESC`,
    [accountId],
  )
  const seen = new Set<string>()
  const candidates: CredentialCandidate[] = []
  for (const row of loaded.rows) {
    if (row.state === 'retired' || row.state === 'rejected') {
      if (seen.has(row.state)) {
        continue
      }
      seen.add(row.state)
    }
    candidates.push(row)
  }
  return candidates
}

function decryptCandidate(config: AppConfig, candidate: CredentialCandidate): string | null {
  if (candidate.key_id !== config.vault.keyId) {
    return null
  }
  try {
    return decryptCredential(config.vault.key, candidate.account_id, candidate.version, {
      keyId: candidate.key_id,
      nonce: candidate.nonce,
      ciphertext: candidate.ciphertext,
      authTag: candidate.auth_tag,
    })
  } catch {
    return null
  }
}

async function nextCredentialVersion(client: PoolClient, accountId: string): Promise<number> {
  const result = await client.query<{ version: number | null }>(
    `SELECT MAX(version) AS version FROM credentials WHERE account_id = $1`,
    [accountId],
  )
  return (result.rows[0]?.version ?? 0) + 1
}

async function applyWorkingPassword(
  client: PoolClient,
  config: AppConfig,
  sibling: RecoverAccountRow,
  workingPassword: string,
): Promise<'CURRENT_OK' | 'PENDING_PROMOTED' | 'STORED_RESTORED'> {
  const candidates = await loadCandidates(client, sibling.id)
  let matching: CredentialCandidate | null = null
  for (const candidate of candidates) {
    const password = decryptCandidate(config, candidate)
    if (password && password === workingPassword) {
      matching = candidate
      break
    }
  }

  await client.query(
    `UPDATE credentials
        SET state = 'rejected',
            retired_at = NOW()
      WHERE account_id = $1
        AND state = 'pending'
        AND ($2::uuid IS NULL OR id <> $2)`,
    [sibling.id, matching?.id ?? null],
  )

  if (matching?.state === 'current') {
    await client.query(
      `UPDATE accounts
          SET credential_state = 'verified',
              last_verified_at = NOW(),
              updated_at = NOW()
        WHERE id = $1`,
      [sibling.id],
    )
    return 'CURRENT_OK'
  }

  if (sibling.credential_id && sibling.credential_id !== matching?.id) {
    await client.query(
      `UPDATE credentials
          SET state = 'retired',
              retired_at = NOW()
        WHERE id = $1`,
      [sibling.credential_id],
    )
  }

  let credentialId = matching?.id ?? null
  if (matching) {
    await client.query(
      `UPDATE credentials
          SET state = 'current',
              activated_at = NOW(),
              retired_at = NULL
        WHERE id = $1`,
      [matching.id],
    )
  } else {
    const version = await nextCredentialVersion(client, sibling.id)
    const encrypted = encryptCredential(config.vault.key, config.vault.keyId, sibling.id, version, workingPassword)
    const inserted = await client.query<{ id: string }>(
      `INSERT INTO credentials (
         account_id, version, key_id, ciphertext, nonce, auth_tag, state, activated_at
       ) VALUES ($1, $2, $3, $4, $5, $6, 'current', NOW())
       RETURNING id`,
      [sibling.id, version, encrypted.keyId, encrypted.ciphertext, encrypted.nonce, encrypted.authTag],
    )
    credentialId = inserted.rows[0]?.id ?? null
  }

  if (!credentialId) {
    throw new Error('Recovered credential is missing.')
  }

  await client.query(
    `UPDATE accounts
        SET current_credential_id = $2,
            credential_state = 'verified',
            last_verified_at = NOW(),
            updated_at = NOW()
      WHERE id = $1`,
    [sibling.id, credentialId],
  )
  return matching?.state === 'pending' ? 'PENDING_PROMOTED' : 'STORED_RESTORED'
}

export async function recoverManagedAccount(
  pool: Pool,
  config: AppConfig,
  input: {
    accountId: string
    actorId: string | null
    requestId: string
    sourceIp: string | null
  },
): Promise<RecoverResult> {
  const account = await loadAccount(pool, input.accountId)
  if (!account) {
    return { status: 404, message: 'Unknown account.' }
  }
  if (account.status !== 'active' || !account.target_enabled) {
    return { status: 400, message: 'Only an active account on an enabled target can be recovered.' }
  }
  if (!(await accountNeedsRecovery(pool, account.id))) {
    return { status: 400, message: 'This account does not need recovery.' }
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
  for (const sibling of siblings) {
    const client = await pool.connect()
    try {
      await client.query('BEGIN')
      const leaseId = await acquireRecoverLease(client, sibling.id, input.actorId)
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
      ownedLeases.push({ accountId: sibling.id, leaseId })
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
       VALUES ($1, $2, 'recovery', 'running', NOW())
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

  const tried = new Set<string>()
  let workingPassword = ''
  let probeFailure: Exclude<SshVerifyOutcome, 'VERIFIED' | 'AUTH_REJECTED'> | null = null

  try {
    const expectedHostIdentity = await sshHostIdentity(pool, account.address)
    for (const sibling of siblings) {
      const candidates = await loadCandidates(pool, sibling.id)
      for (const candidate of candidates) {
        const password = decryptCandidate(config, candidate)
        if (!password || tried.has(password)) {
          continue
        }
        tried.add(password)
        const probed = await verifyDebianSshPassword({
          address: account.address,
          port: 22,
          username: account.username,
          password,
          expectedHostIdentity,
        })
        if (probed.outcome === 'VERIFIED') {
          workingPassword = password
          break
        }
        if (probed.outcome !== 'AUTH_REJECTED') {
          probeFailure = probed.outcome
          break
        }
      }
      if (workingPassword || probeFailure) {
        break
      }
    }

    const finishClient = await pool.connect()
    try {
      await finishClient.query('BEGIN')
      if (probeFailure) {
        if (jobId) {
          await finishClient.query(
            `UPDATE rotation_jobs
                SET status = 'needs_recovery',
                    error_code = $2,
                    finished_at = NOW(),
                    updated_at = NOW()
              WHERE id = $1`,
            [jobId, probeFailure],
          )
        }
        await writeAuditEvent(finishClient, {
          actorId: input.actorId,
          actorType: input.actorId ? 'user' : 'system',
          action: 'account.recover',
          outcome: 'failure',
          requestId: input.requestId,
          sourceIp: input.sourceIp,
          reasonCode: probeFailure,
          safeId: account.safe_id,
          accountId: account.id,
          jobId,
        })
        await finishClient.query('COMMIT')
        return {
          status: 409,
          message: probeMessage[probeFailure],
        }
      }

      if (!workingPassword) {
        for (const sibling of siblings) {
          await finishClient.query(
            `UPDATE credentials
                SET state = 'rejected',
                    retired_at = NOW()
              WHERE account_id = $1
                AND state = 'pending'`,
            [sibling.id],
          )
          await finishClient.query(
            `UPDATE accounts
                SET credential_state = 'unknown',
                    updated_at = NOW()
              WHERE id = $1`,
            [sibling.id],
          )
        }
        if (jobId) {
          await finishClient.query(
            `UPDATE rotation_jobs
                SET status = 'needs_recovery',
                    error_code = 'NO_WORKING_PASSWORD',
                    finished_at = NOW(),
                    updated_at = NOW()
              WHERE id = $1`,
            [jobId],
          )
        }
        await writeAuditEvent(finishClient, {
          actorId: input.actorId,
          actorType: input.actorId ? 'user' : 'system',
          action: 'account.recover',
          outcome: 'failure',
          requestId: input.requestId,
          sourceIp: input.sourceIp,
          reasonCode: 'NO_WORKING_PASSWORD',
          safeId: account.safe_id,
          accountId: account.id,
          jobId,
        })
        await finishClient.query('COMMIT')
        return {
          status: 409,
          message: 'None of the stored passwords were accepted. Reconcile the account if a reconciliation account is enrolled.',
        }
      }

      let reasonCode: 'CURRENT_OK' | 'PENDING_PROMOTED' | 'STORED_RESTORED' = 'CURRENT_OK'
      for (const sibling of siblings) {
        const applied = await applyWorkingPassword(finishClient, config, sibling, workingPassword)
        if (applied !== 'CURRENT_OK') {
          reasonCode = applied
        }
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
        action: 'account.recover',
        outcome: 'success',
        requestId: input.requestId,
        sourceIp: input.sourceIp,
        reasonCode,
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

    return { status: 200, message: 'The stored password was recovered. The account is verified again.' }
  } catch (error) {
    if (jobId) {
      await pool.query(
        `UPDATE rotation_jobs
            SET status = 'needs_recovery',
                error_code = 'RECOVER_INTERRUPTED',
                finished_at = NOW(),
                updated_at = NOW()
          WHERE id = $1
            AND status = 'running'`,
        [jobId],
      )
    }
    throw error
  } finally {
    workingPassword = ''
    tried.clear()
    for (const lease of ownedLeases) {
      await pool.query(`DELETE FROM account_leases WHERE account_id = $1 AND lease_id = $2`, [lease.accountId, lease.leaseId])
    }
  }
}

const recoveryCooldownMs = 60_000

async function latestSiblingRecovery(
  pool: Pool,
  accountId: string,
): Promise<{ status: string; error_code: string | null; finished_at: Date | null } | null> {
  const result = await pool.query<{ status: string; error_code: string | null; finished_at: Date | null }>(
    `SELECT rotation_jobs.status, rotation_jobs.error_code, rotation_jobs.finished_at
       FROM rotation_jobs
       JOIN accounts AS job_accounts ON job_accounts.id = rotation_jobs.account_id
       JOIN target_servers AS job_targets ON job_targets.id = job_accounts.target_id
       JOIN accounts ON accounts.id = $1
       JOIN target_servers ON target_servers.id = accounts.target_id
      WHERE rotation_jobs.trigger = 'recovery'
        AND job_targets.address = target_servers.address
        AND job_accounts.username = accounts.username
        AND job_accounts.purpose = 'managed'
      ORDER BY rotation_jobs.created_at DESC
      LIMIT 1`,
    [accountId],
  )
  return result.rows[0] ?? null
}

async function hasNewerRepairWork(pool: Pool, accountId: string, since: Date | null): Promise<boolean> {
  if (!since) {
    return false
  }
  const result = await pool.query<{ present: boolean }>(
    `SELECT EXISTS (
        SELECT 1
          FROM rotation_jobs
          JOIN accounts AS job_accounts ON job_accounts.id = rotation_jobs.account_id
          JOIN target_servers AS job_targets ON job_targets.id = job_accounts.target_id
          JOIN accounts ON accounts.id = $1
          JOIN target_servers ON target_servers.id = accounts.target_id
         WHERE job_targets.address = target_servers.address
           AND job_accounts.username = accounts.username
           AND job_accounts.purpose = 'managed'
           AND rotation_jobs.trigger <> 'recovery'
           AND rotation_jobs.created_at > $2
      ) OR EXISTS (
        SELECT 1
          FROM credentials
          JOIN accounts AS credential_accounts ON credential_accounts.id = credentials.account_id
          JOIN target_servers AS credential_targets ON credential_targets.id = credential_accounts.target_id
          JOIN accounts ON accounts.id = $1
          JOIN target_servers ON target_servers.id = accounts.target_id
         WHERE credential_targets.address = target_servers.address
           AND credential_accounts.username = accounts.username
           AND credential_accounts.purpose = 'managed'
           AND credentials.state = 'pending'
      ) AS present`,
    [accountId, since],
  )
  return Boolean(result.rows[0]?.present)
}

export async function shouldAutoRecover(pool: Pool, accountId: string): Promise<boolean> {
  if (!(await accountNeedsRecovery(pool, accountId))) {
    return false
  }
  const latest = await latestSiblingRecovery(pool, accountId)
  if (!latest || latest.status === 'running' || latest.status === 'succeeded') {
    return latest?.status !== 'running'
  }
  if (latest.error_code === 'NO_WORKING_PASSWORD') {
    return hasNewerRepairWork(pool, accountId, latest.finished_at)
  }
  if (!latest.finished_at) {
    return true
  }
  return Date.now() - latest.finished_at.getTime() >= recoveryCooldownMs
}

export async function recoverAccountIfNeeded(
  pool: Pool,
  config: AppConfig,
  input: {
    accountId: string
    actorId: string | null
    requestId: string
    sourceIp: string | null
  },
): Promise<RecoverResult | null> {
  if (!(await accountNeedsRecovery(pool, input.accountId))) {
    return null
  }
  return recoverManagedAccount(pool, config, input)
}

export async function recoverDueAccounts(pool: Pool, config: AppConfig): Promise<void> {
  const due = await pool.query<{ id: string }>(
    `SELECT DISTINCT ON (target_servers.address, accounts.username) accounts.id
       FROM accounts
       JOIN target_servers ON target_servers.id = accounts.target_id
      WHERE accounts.purpose = 'managed'
        AND accounts.status = 'active'
        AND target_servers.enabled = TRUE
        AND (
          accounts.credential_state IN ('unknown', 'rotation_pending')
          OR EXISTS (
            SELECT 1 FROM credentials
             WHERE credentials.account_id = accounts.id
               AND credentials.state = 'pending'
          )
          OR (
            SELECT rotation_jobs.status
              FROM rotation_jobs
             WHERE rotation_jobs.account_id = accounts.id
             ORDER BY rotation_jobs.created_at DESC
             LIMIT 1
          ) = 'needs_recovery'
        )
      ORDER BY target_servers.address, accounts.username, accounts.id`,
  )

  for (const row of due.rows) {
    if (!(await shouldAutoRecover(pool, row.id))) {
      continue
    }
    await recoverManagedAccount(pool, config, {
      accountId: row.id,
      actorId: null,
      requestId: randomUUID(),
      sourceIp: null,
    }).catch(() => undefined)
  }
}

export function startAccountRecoveryLoop(pool: Pool, config: AppConfig): () => void {
  let running = false
  const tick = () => {
    if (running) {
      return
    }
    running = true
    void recoverDueAccounts(pool, config)
      .catch(() => undefined)
      .finally(() => {
        running = false
      })
  }
  tick()
  const timer = setInterval(tick, 15_000)
  timer.unref()
  return () => {
    clearInterval(timer)
  }
}
