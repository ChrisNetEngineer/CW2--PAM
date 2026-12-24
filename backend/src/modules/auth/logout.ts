import type { Pool } from 'pg'
import { writeAuditEvent } from '../audit/write.js'
import { digestToken } from '../../security/tokens.js'

export async function revokeSession(
  pool: Pool,
  input: {
    sessionToken: string
    userId: string
    requestId: string
    sourceIp: string | null
  },
): Promise<void> {
  const client = await pool.connect()

  try {
    await client.query('BEGIN')
    await client.query(
      `UPDATE web_auth_sessions
          SET revoked_at = NOW()
        WHERE token_digest = $1
          AND revoked_at IS NULL`,
      [digestToken(input.sessionToken)],
    )
    await writeAuditEvent(client, {
      actorId: input.userId,
      actorType: 'user',
      action: 'auth.logout',
      outcome: 'success',
      requestId: input.requestId,
      sourceIp: input.sourceIp,
      reasonCode: null,
    })
    await client.query('COMMIT')
  } catch (error) {
    await client.query('ROLLBACK')
    throw error
  } finally {
    client.release()
  }
}
