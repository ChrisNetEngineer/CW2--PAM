import { randomUUID } from 'node:crypto'
import type { Pool, PoolClient } from 'pg'
import type { AppConfig } from '../../config/env.js'
import { verifyDebianSshPassword, type SshVerifyOutcome } from '../../adapters/debianSsh.js'
import { verifyDebianXrdpPassword } from '../../adapters/debianXrdp.js'
import { targetRegistrationError } from '../../security/targetAllowlist.js'
import { decryptCredential } from '../../security/vault.js'
import { writeAuditEvent } from '../audit/write.js'
import { recordHostIdentityOnFirstSuccess } from '../targets/hostIdentity.js'
import { recoverAccountIfNeeded } from './recover.js'

export type VerifyAccountResult = {
  outcome: SshVerifyOutcome
  message: string
}

type VerifyRow = {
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

const outcomeMessage: Record<SshVerifyOutcome, string> = {
  VERIFIED: 'The stored password was accepted by the target.',
  AUTH_REJECTED: 'The target rejected the stored password.',
  UNREACHABLE: 'The target could not be reached.',
  HOST_IDENTITY_ERROR: 'The target host identity does not match the recorded fingerprint.',
  TIMEOUT: 'The target did not respond in time.',
  UNKNOWN: 'Verification could not be completed.',
}

async function acquireVerifyLease(client: PoolClient, accountId: string, ownerId: string): Promise<string | null> {
  await client.query(`DELETE FROM account_leases WHERE account_id = $1 AND expires_at <= NOW()`, [accountId])
  const leaseId = randomUUID()
  try {
    await client.query(
      `INSERT INTO account_leases (account_id, lease_id, purpose, owner_id, expires_at)
       VALUES ($1, $2, 'verify', $3, NOW() + INTERVAL '45 seconds')`,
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

async function releaseVerifyLease(pool: Pool, accountId: string, leaseId: string): Promise<void> {
  await pool.query(`DELETE FROM account_leases WHERE account_id = $1 AND lease_id = $2`, [accountId, leaseId])
}

export async function verifyManagedAccount(
  pool: Pool,
  config: AppConfig,
  input: {
    accountId: string
    actorId: string
    requestId: string
    sourceIp: string | null
  },
): Promise<
  | { status: 404; message: string }
  | { status: 400; message: string }
  | { status: 409; message: string }
  | { status: 200; result: VerifyAccountResult }
> {
  const loaded = await pool.query<VerifyRow>(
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
    [input.accountId],
  )
  let account = loaded.rows[0]
  if (!account) {
    return { status: 404, message: 'Unknown account.' }
  }
  if (account.status !== 'active') {
    return { status: 400, message: 'Only an active account can be verified.' }
  }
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
    const refreshed = await pool.query<VerifyRow>(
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
      [input.accountId],
    )
    account = refreshed.rows[0]
    if (!account) {
      return { status: 404, message: 'Unknown account.' }
    }
  }
  if (!account.target_enabled) {
    return { status: 400, message: 'The target is disabled.' }
  }
  const sshAccount = account.adapter_key === 'debian_ssh' && account.protocol === 'SSH'
  const xrdpAccount = account.adapter_key === 'debian_xrdp' && account.protocol === 'RDP'
  if (!sshAccount && !xrdpAccount) {
    return { status: 400, message: 'Password verification is available for Debian SSH and Debian XRDP accounts.' }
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
    account.port,
    account.protocol,
    config.targetAllowlist,
    config.targetAllowedPorts,
  )
  if (allowlistError) {
    return { status: 400, message: allowlistError }
  }

  const leaseClient = await pool.connect()
  let leaseId: string | null = null
  try {
    await leaseClient.query('BEGIN')
    leaseId = await acquireVerifyLease(leaseClient, account.id, input.actorId)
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

  let password = ''
  try {
    password = decryptCredential(config.vault.key, account.id, account.version, {
      keyId: account.key_id,
      nonce: account.nonce,
      ciphertext: account.ciphertext,
      authTag: account.auth_tag,
    })

    const verifyResult = sshAccount
      ? await verifyDebianSshPassword({
          address: account.address,
          port: account.port,
          username: account.username,
          password,
          expectedHostIdentity: account.host_identity,
        })
      : await verifyDebianXrdpPassword({
          address: account.address,
          port: account.port,
          username: account.username,
          password,
          expectedHostIdentity: account.host_identity,
        })
    password = ''

    const client = await pool.connect()
    try {
      await client.query('BEGIN')
      if (verifyResult.outcome === 'VERIFIED' && verifyResult.hostIdentity) {
        const identityResult = await recordHostIdentityOnFirstSuccess(
          client,
          account.target_id,
          verifyResult.hostIdentity,
        )
        if (identityResult === 'mismatch') {
          await client.query(
            `UPDATE accounts
                SET credential_state = CASE WHEN credential_state = 'verified' THEN 'verified' ELSE 'unverified' END,
                    updated_at = NOW()
              WHERE id = $1`,
            [account.id],
          )
          await writeAuditEvent(client, {
            actorId: input.actorId,
            actorType: 'user',
            action: 'account.verify',
            outcome: 'failure',
            requestId: input.requestId,
            sourceIp: input.sourceIp,
            reasonCode: 'HOST_IDENTITY_ERROR',
            safeId: account.safe_id,
            accountId: account.id,
          })
          await client.query('COMMIT')
          return {
            status: 200,
            result: {
              outcome: 'HOST_IDENTITY_ERROR',
              message: xrdpAccount
                ? 'The target host identity does not match the recorded certificate.'
                : outcomeMessage.HOST_IDENTITY_ERROR,
            },
          }
        }

        await client.query(
          `UPDATE accounts
              SET credential_state = 'verified',
                  last_verified_at = NOW(),
                  updated_at = NOW()
            WHERE id = $1`,
          [account.id],
        )
      } else if (verifyResult.outcome === 'AUTH_REJECTED') {
        await client.query(
          `UPDATE accounts
              SET credential_state = 'unverified',
                  updated_at = NOW()
            WHERE id = $1`,
          [account.id],
        )
      }

      await writeAuditEvent(client, {
        actorId: input.actorId,
        actorType: 'user',
        action: 'account.verify',
        outcome: verifyResult.outcome === 'VERIFIED' ? 'success' : 'failure',
        requestId: input.requestId,
        sourceIp: input.sourceIp,
        reasonCode: verifyResult.outcome,
        safeId: account.safe_id,
        accountId: account.id,
      })
      await client.query('COMMIT')
    } catch (error) {
      await client.query('ROLLBACK')
      throw error
    } finally {
      client.release()
    }

    return {
      status: 200,
      result: {
        outcome: verifyResult.outcome,
        message:
          xrdpAccount && verifyResult.outcome === 'HOST_IDENTITY_ERROR'
            ? 'The target host identity does not match the recorded certificate.'
            : outcomeMessage[verifyResult.outcome],
      },
    }
  } finally {
    password = ''
    if (leaseId) {
      await releaseVerifyLease(pool, account.id, leaseId)
    }
  }
}
