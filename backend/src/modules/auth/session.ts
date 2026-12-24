import type { Pool } from 'pg'
import type { AppConfig } from '../../config/env.js'
import { createOpaqueToken, digestToken } from '../../security/tokens.js'

export type SessionUser = {
  id: string
  username: string
  displayName: string
  role: string
  mustChangePassword: boolean
  expiresAt: string
  csrfToken: string
}

export type LoadedSession = SessionUser & {
  authSessionId: string
  csrfDigest: string
}

type SessionRow = {
  auth_session_id: string
  user_id: string
  username_normalized: string
  display_name: string
  role: string
  must_change_password: boolean
  absolute_expires_at: Date
  csrf_digest: string
}

export async function loadSession(
  pool: Pool,
  config: AppConfig,
  sessionToken: string | undefined,
  options: { rotateCsrf?: boolean } = {},
): Promise<LoadedSession | null> {
  if (!sessionToken) {
    return null
  }

  const rotateCsrf = options.rotateCsrf ?? true
  const csrfToken = rotateCsrf ? createOpaqueToken() : ''
  const result = await pool.query<SessionRow>(
    `UPDATE web_auth_sessions AS session
        SET last_seen_at = NOW(),
            expires_at = LEAST(session.absolute_expires_at, NOW() + ($2::int * INTERVAL '1 millisecond')),
            csrf_digest = CASE WHEN $4::boolean THEN $3 ELSE session.csrf_digest END
       FROM users
       JOIN roles ON roles.id = users.role_id
      WHERE session.token_digest = $1
        AND session.revoked_at IS NULL
        AND session.expires_at > NOW()
        AND session.absolute_expires_at > NOW()
        AND users.id = session.user_id
        AND users.enabled = TRUE
        AND users.auth_version = session.auth_version
      RETURNING session.id AS auth_session_id,
                users.id AS user_id,
                users.username_normalized,
                users.display_name,
                roles.name AS role,
                users.must_change_password,
                session.absolute_expires_at,
                session.csrf_digest`,
    [digestToken(sessionToken), config.sessionIdleMs, digestToken(csrfToken || 'unused'), rotateCsrf],
  )

  const row = result.rows[0]
  if (!row) {
    return null
  }

  return {
    id: row.user_id,
    username: row.username_normalized,
    displayName: row.display_name,
    role: row.role,
    mustChangePassword: row.must_change_password,
    expiresAt: row.absolute_expires_at.toISOString(),
    csrfToken,
    authSessionId: row.auth_session_id,
    csrfDigest: row.csrf_digest,
  }
}
