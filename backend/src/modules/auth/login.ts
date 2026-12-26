import argon2 from 'argon2'
import type { Pool, PoolClient } from 'pg'
import type { AppConfig } from '../../config/env.js'
import { writeAuditEvent } from '../audit/write.js'
import { createOpaqueToken, digestToken } from '../../security/tokens.js'

export type AuthenticatedUser = {
  id: string
  username: string
  displayName: string
  role: string
  mustChangePassword: boolean
  authVersion: number
}

export type LoginSuccess = {
  sessionToken: string
  csrfToken: string
  expiresAt: Date
  user: {
    id: string
    username: string
    displayName: string
    role: string
    mustChangePassword: boolean
  }
}

type UserRow = {
  id: string
  username_normalized: string
  display_name: string
  password_hash: string
  role: string
  enabled: boolean
  must_change_password: boolean
  auth_version: number
}

let dummyHashPromise: Promise<string> | undefined

function dummyHash(): Promise<string> {
  dummyHashPromise ??= argon2.hash('pam-dummy-password-not-used', {
    type: argon2.argon2id,
    memoryCost: 19456,
    timeCost: 2,
    parallelism: 1,
  })
  return dummyHashPromise
}

export async function checkPassword(
  pool: Pool,
  input: {
    username: string
    password: string
    requestId: string
    sourceIp: string | null
  },
): Promise<AuthenticatedUser | null> {
  const username = input.username.trim().toLowerCase()
  const client = await pool.connect()

  try {
    await client.query('BEGIN')

    const result = await client.query<UserRow>(
      `SELECT users.id, users.username_normalized, users.display_name, users.password_hash,
              roles.name AS role, users.enabled, users.must_change_password, users.auth_version
         FROM users
         JOIN roles ON roles.id = users.role_id
        WHERE users.username_normalized = $1`,
      [username],
    )

    const user = result.rows[0]
    const hashToVerify = user?.password_hash ?? (await dummyHash())
    const passwordMatches = await argon2.verify(hashToVerify, input.password)

    if (!user || !passwordMatches || !user.enabled) {
      await writeAuditEvent(client, {
        actorId: user?.id ?? null,
        actorType: user ? 'user' : 'system',
        action: 'auth.login',
        outcome: 'failure',
        requestId: input.requestId,
        sourceIp: input.sourceIp,
        reasonCode: 'INVALID_CREDENTIALS',
      })
      await client.query('COMMIT')
      return null
    }

    await client.query('COMMIT')
    return {
      id: user.id,
      username: user.username_normalized,
      displayName: user.display_name,
      role: user.role,
      mustChangePassword: user.must_change_password,
      authVersion: user.auth_version,
    }
  } catch (error) {
    await client.query('ROLLBACK')
    throw error
  } finally {
    client.release()
  }
}

export async function openAuthenticatedSession(
  client: PoolClient,
  config: AppConfig,
  user: AuthenticatedUser,
  input: {
    requestId: string
    sourceIp: string | null
    reasonCode: string | null
  },
): Promise<LoginSuccess> {
  const sessionToken = createOpaqueToken()
  const csrfToken = createOpaqueToken()
  const now = Date.now()
  const expiresAt = new Date(now + config.sessionIdleMs)
  const absoluteExpiresAt = new Date(now + config.sessionAbsoluteMs)

  await client.query(
    `INSERT INTO web_auth_sessions (
       user_id, token_digest, csrf_digest, expires_at, absolute_expires_at, auth_version
     ) VALUES ($1, $2, $3, $4, $5, $6)`,
    [
      user.id,
      digestToken(sessionToken),
      digestToken(csrfToken),
      expiresAt.toISOString(),
      absoluteExpiresAt.toISOString(),
      user.authVersion,
    ],
  )

  await client.query(
    `UPDATE users
        SET last_login_at = NOW(), updated_at = NOW()
      WHERE id = $1`,
    [user.id],
  )

  await writeAuditEvent(client, {
    actorId: user.id,
    actorType: 'user',
    action: 'auth.login',
    outcome: 'success',
    requestId: input.requestId,
    sourceIp: input.sourceIp,
    reasonCode: input.reasonCode,
  })

  return {
    sessionToken,
    csrfToken,
    expiresAt,
    user: {
      id: user.id,
      username: user.username,
      displayName: user.displayName,
      role: user.role,
      mustChangePassword: user.mustChangePassword,
    },
  }
}
