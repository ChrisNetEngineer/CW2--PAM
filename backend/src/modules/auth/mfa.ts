import type { Pool, PoolClient } from 'pg'
import type { AppConfig } from '../../config/env.js'
import { consumeRateLimit } from '../../security/rateLimit.js'
import {
  createRecoveryCodes,
  createTotpSecret,
  decryptTotpSecret,
  encodeBase32,
  encryptTotpSecret,
  matchTotpCode,
  normalizeRecoveryCode,
  otpauthUri,
} from '../../security/totp.js'
import { createOpaqueToken, digestToken, tokenDigestMatches } from '../../security/tokens.js'
import { writeAuditEvent } from '../audit/write.js'
import { openAuthenticatedSession, type AuthenticatedUser, type LoginSuccess } from './login.js'

const CHALLENGE_MS = 5 * 60 * 1000

type ChallengeRow = {
  id: string
  user_id: string
  purpose: 'enroll' | 'verify'
  expires_at: Date
  consumed_at: Date | null
  key_id: string | null
  ciphertext: Buffer | null
  nonce: Buffer | null
  auth_tag: Buffer | null
  username_normalized: string
  display_name: string
  role: string
  enabled: boolean
  must_change_password: boolean
  auth_version: number
}

type MfaRow = {
  key_id: string
  ciphertext: Buffer
  nonce: Buffer
  auth_tag: Buffer
  last_accepted_step: string | null
}

export type MfaChallenge =
  | { status: 'mfa_setup'; challenge: string; otpauthUri: string; secret: string }
  | { status: 'mfa_required'; challenge: string }

export type MfaResult =
  | { ok: true; session: LoginSuccess; recoveryCodes?: string[] }
  | { ok: false; status: 401 | 429; message: string }

function publicUser(row: ChallengeRow): AuthenticatedUser {
  return {
    id: row.user_id,
    username: row.username_normalized,
    displayName: row.display_name,
    role: row.role,
    mustChangePassword: row.must_change_password,
    authVersion: row.auth_version,
  }
}

async function loadChallenge(client: PoolClient, token: string): Promise<ChallengeRow | null> {
  const result = await client.query<ChallengeRow>(
    `SELECT mfa_challenges.id, mfa_challenges.user_id, mfa_challenges.purpose, mfa_challenges.expires_at,
            mfa_challenges.consumed_at, mfa_challenges.key_id, mfa_challenges.ciphertext,
            mfa_challenges.nonce, mfa_challenges.auth_tag,
            users.username_normalized, users.display_name, roles.name AS role, users.enabled,
            users.must_change_password, users.auth_version
       FROM mfa_challenges
       JOIN users ON users.id = mfa_challenges.user_id
       JOIN roles ON roles.id = users.role_id
      WHERE mfa_challenges.token_digest = $1
      FOR UPDATE OF mfa_challenges`,
    [digestToken(token)],
  )
  const row = result.rows[0]
  if (!row || row.consumed_at || row.expires_at.getTime() <= Date.now() || !row.enabled) {
    return null
  }
  return row
}

async function auditMfaFailure(
  client: PoolClient,
  userId: string | null,
  requestId: string,
  sourceIp: string | null,
  reasonCode: string,
): Promise<void> {
  await writeAuditEvent(client, {
    actorId: userId,
    actorType: userId ? 'user' : 'system',
    action: 'auth.mfa',
    outcome: 'failure',
    requestId,
    sourceIp,
    reasonCode,
  })
}

export async function beginMfaChallenge(pool: Pool, config: AppConfig, user: AuthenticatedUser): Promise<MfaChallenge> {
  const challenge = createOpaqueToken()
  const enrolled = await pool.query<{ user_id: string }>(`SELECT user_id FROM user_mfa WHERE user_id = $1`, [user.id])
  const purpose = enrolled.rows[0] ? 'verify' : 'enroll'
  const secret = purpose === 'enroll' ? createTotpSecret() : null
  const encrypted = secret ? encryptTotpSecret(config.vault.key, config.vault.keyId, user.id, secret) : null

  const client = await pool.connect()
  try {
    await client.query('BEGIN')
    await client.query(
      `UPDATE mfa_challenges
          SET consumed_at = NOW()
        WHERE user_id = $1
          AND consumed_at IS NULL`,
      [user.id],
    )
    await client.query(
      `INSERT INTO mfa_challenges (
         user_id, token_digest, purpose, expires_at, key_id, ciphertext, nonce, auth_tag
       ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [
        user.id,
        digestToken(challenge),
        purpose,
        new Date(Date.now() + CHALLENGE_MS).toISOString(),
        encrypted?.keyId ?? null,
        encrypted?.ciphertext ?? null,
        encrypted?.nonce ?? null,
        encrypted?.authTag ?? null,
      ],
    )
    await client.query('COMMIT')
  } catch (error) {
    await client.query('ROLLBACK')
    throw error
  } finally {
    client.release()
  }

  if (purpose === 'enroll' && secret) {
    return {
      status: 'mfa_setup',
      challenge,
      otpauthUri: otpauthUri(user.username, secret),
      secret: encodeBase32(secret),
    }
  }

  return { status: 'mfa_required', challenge }
}

async function finishChallenge(
  pool: Pool,
  config: AppConfig,
  input: {
    challenge: string
    requestId: string
    sourceIp: string | null
    purpose: 'enroll' | 'verify'
    verify: (client: PoolClient, row: ChallengeRow) => Promise<{ step?: number; recoveryCodeId?: string } | null>
    reasonCode: string
  },
): Promise<MfaResult> {
  if (!consumeRateLimit(`mfa:${digestToken(input.challenge)}`, 5, 5 * 60 * 1000)) {
    return { ok: false, status: 429, message: 'Too many sign-in attempts. Try again later.' }
  }

  const client = await pool.connect()
  try {
    await client.query('BEGIN')
    const row = await loadChallenge(client, input.challenge)
    if (!row || row.purpose !== input.purpose) {
      await auditMfaFailure(client, row?.user_id ?? null, input.requestId, input.sourceIp, 'CHALLENGE_INVALID')
      await client.query('COMMIT')
      return { ok: false, status: 401, message: 'Unable to sign in. Check your details and try again.' }
    }

    const accepted = await input.verify(client, row)
    if (!accepted) {
      await auditMfaFailure(client, row.user_id, input.requestId, input.sourceIp, 'INVALID_CODE')
      await client.query('COMMIT')
      return { ok: false, status: 401, message: 'Unable to sign in. Check your details and try again.' }
    }

    let recoveryCodes: string[] | undefined
    if (input.purpose === 'enroll') {
      if (!row.key_id || !row.ciphertext || !row.nonce || !row.auth_tag || accepted.step === undefined) {
        await auditMfaFailure(client, row.user_id, input.requestId, input.sourceIp, 'CHALLENGE_INVALID')
        await client.query('COMMIT')
        return { ok: false, status: 401, message: 'Unable to sign in. Check your details and try again.' }
      }
      await client.query(
        `INSERT INTO user_mfa (user_id, key_id, ciphertext, nonce, auth_tag, last_accepted_step)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [row.user_id, row.key_id, row.ciphertext, row.nonce, row.auth_tag, accepted.step],
      )
      recoveryCodes = createRecoveryCodes()
      for (const code of recoveryCodes) {
        await client.query(
          `INSERT INTO user_recovery_codes (user_id, code_digest) VALUES ($1, $2)`,
          [row.user_id, digestToken(normalizeRecoveryCode(code))],
        )
      }
      await writeAuditEvent(client, {
        actorId: row.user_id,
        actorType: 'user',
        action: 'auth.mfa_enroll',
        outcome: 'success',
        requestId: input.requestId,
        sourceIp: input.sourceIp,
        reasonCode: null,
      })
    } else if (accepted.step !== undefined) {
      await client.query(`UPDATE user_mfa SET last_accepted_step = $2 WHERE user_id = $1`, [row.user_id, accepted.step])
    } else if (accepted.recoveryCodeId) {
      await client.query(`UPDATE user_recovery_codes SET used_at = NOW() WHERE id = $1 AND used_at IS NULL`, [
        accepted.recoveryCodeId,
      ])
    }

    await client.query(`UPDATE mfa_challenges SET consumed_at = NOW() WHERE id = $1`, [row.id])
    const session = await openAuthenticatedSession(client, config, publicUser(row), {
      requestId: input.requestId,
      sourceIp: input.sourceIp,
      reasonCode: input.reasonCode,
    })
    await client.query('COMMIT')
    return recoveryCodes ? { ok: true, session, recoveryCodes } : { ok: true, session }
  } catch (error) {
    await client.query('ROLLBACK')
    throw error
  } finally {
    client.release()
  }
}

export async function confirmMfaEnrollment(
  pool: Pool,
  config: AppConfig,
  input: { challenge: string; code: string; requestId: string; sourceIp: string | null },
): Promise<MfaResult> {
  return finishChallenge(pool, config, {
    ...input,
    purpose: 'enroll',
    reasonCode: 'MFA_ENROLLED',
    verify: async (_client, row) => {
      if (!row.key_id || !row.ciphertext || !row.nonce || !row.auth_tag) {
        return null
      }
      try {
        const secret = decryptTotpSecret(config.vault.key, row.user_id, {
          keyId: row.key_id,
          ciphertext: row.ciphertext,
          nonce: row.nonce,
          authTag: row.auth_tag,
        })
        const step = matchTotpCode(secret, input.code, null)
        return step === null ? null : { step }
      } catch {
        return null
      }
    },
  })
}

export async function verifyMfaCode(
  pool: Pool,
  config: AppConfig,
  input: { challenge: string; code: string; requestId: string; sourceIp: string | null },
): Promise<MfaResult> {
  return finishChallenge(pool, config, {
    ...input,
    purpose: 'verify',
    reasonCode: 'MFA_VERIFIED',
    verify: async (client, row) => {
      const stored = await client.query<MfaRow>(
        `SELECT key_id, ciphertext, nonce, auth_tag, last_accepted_step
           FROM user_mfa
          WHERE user_id = $1
          FOR UPDATE`,
        [row.user_id],
      )
      const mfa = stored.rows[0]
      if (!mfa) {
        return null
      }
      try {
        const secret = decryptTotpSecret(config.vault.key, row.user_id, {
          keyId: mfa.key_id,
          ciphertext: mfa.ciphertext,
          nonce: mfa.nonce,
          authTag: mfa.auth_tag,
        })
        const lastStep = mfa.last_accepted_step === null ? null : Number(mfa.last_accepted_step)
        const step = matchTotpCode(secret, input.code, lastStep)
        return step === null ? null : { step }
      } catch {
        return null
      }
    },
  })
}

export async function verifyMfaRecovery(
  pool: Pool,
  config: AppConfig,
  input: { challenge: string; recoveryCode: string; requestId: string; sourceIp: string | null },
): Promise<MfaResult> {
  return finishChallenge(pool, config, {
    challenge: input.challenge,
    requestId: input.requestId,
    sourceIp: input.sourceIp,
    purpose: 'verify',
    reasonCode: 'MFA_RECOVERY',
    verify: async (client, row) => {
      const normalized = normalizeRecoveryCode(input.recoveryCode)
      if (normalized.length < 8) {
        return null
      }
      const stored = await client.query<{ id: string; code_digest: string }>(
        `SELECT id, code_digest
           FROM user_recovery_codes
          WHERE user_id = $1
            AND used_at IS NULL
          FOR UPDATE`,
        [row.user_id],
      )
      const match = stored.rows.find((item) => tokenDigestMatches(normalized, item.code_digest))
      return match ? { recoveryCodeId: match.id } : null
    },
  })
}

export async function resetUserMfa(
  pool: Pool,
  input: {
    userId: string
    actorId: string
    requestId: string
    sourceIp: string | null
  },
): Promise<'ok' | 'self' | 'missing'> {
  if (input.userId === input.actorId) {
    return 'self'
  }

  const client = await pool.connect()
  try {
    await client.query('BEGIN')
    const user = await client.query<{ id: string }>(`SELECT id FROM users WHERE id = $1 FOR UPDATE`, [input.userId])
    if (!user.rows[0]) {
      await client.query('ROLLBACK')
      return 'missing'
    }
    await client.query(`DELETE FROM user_mfa WHERE user_id = $1`, [input.userId])
    await client.query(`DELETE FROM user_recovery_codes WHERE user_id = $1`, [input.userId])
    await client.query(
      `UPDATE mfa_challenges SET consumed_at = NOW() WHERE user_id = $1 AND consumed_at IS NULL`,
      [input.userId],
    )
    await client.query(`UPDATE users SET auth_version = auth_version + 1, updated_at = NOW() WHERE id = $1`, [input.userId])
    await client.query(
      `UPDATE web_auth_sessions SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`,
      [input.userId],
    )
    await writeAuditEvent(client, {
      actorId: input.actorId,
      actorType: 'user',
      action: 'auth.mfa_reset',
      outcome: 'success',
      requestId: input.requestId,
      sourceIp: input.sourceIp,
      reasonCode: null,
    })
    await client.query('COMMIT')
    return 'ok'
  } catch (error) {
    await client.query('ROLLBACK')
    throw error
  } finally {
    client.release()
  }
}
