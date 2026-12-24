import type { Pool } from 'pg'
import { writeAuditEvent } from '../audit/write.js'
import { terminateLiveSession } from './gateway.js'
import { listSessionInput, type SessionInputEvent } from './inputLog.js'

const PAGE_SIZE = 8
const LIVE_STATUSES = ['requested', 'connecting', 'active', 'closing'] as const

export type SessionListItem = {
  id: string
  status: string
  protocol: string
  createdAt: string
  connectedAt: string | null
  endedAt: string | null
  endReason: string | null
  userUsername: string
  userDisplayName: string
  accountUsername: string
  targetName: string
  safeName: string
  live: boolean
}

type SessionListRow = {
  id: string
  status: string
  protocol: string
  created_at: Date
  connected_at: Date | null
  ended_at: Date | null
  end_reason: string | null
  user_username: string
  user_display_name: string
  account_username: string
  target_name: string
  safe_name: string
}

export async function listPrivilegedSessions(
  pool: Pool,
  input: {
    page?: number
    status?: 'live' | 'closed' | 'failed' | 'interrupted'
    user?: string
  },
): Promise<{ items: SessionListItem[]; page: number; pageSize: number; total: number }> {
  const filters: string[] = []
  const values: Array<string | number> = []

  if (input.status === 'live') {
    filters.push(`sessions.status IN ('requested', 'connecting', 'active', 'closing')`)
  } else if (input.status) {
    values.push(input.status)
    filters.push(`sessions.status = $${values.length}`)
  }
  if (input.user) {
    values.push(`%${input.user.replace(/[\\%_]/g, (character) => `\\${character}`)}%`)
    filters.push(
      `(users.username_normalized ILIKE $${values.length} ESCAPE '\\' OR users.display_name ILIKE $${values.length} ESCAPE '\\')`,
    )
  }

  const where = filters.length > 0 ? `WHERE ${filters.join(' AND ')}` : ''
  const from = `FROM sessions
           JOIN users ON users.id = sessions.user_id
           LEFT JOIN accounts ON accounts.id = sessions.account_id
           LEFT JOIN target_servers ON target_servers.id = accounts.target_id
           LEFT JOIN safes ON safes.id = accounts.safe_id`

  const totalResult = await pool.query<{ total: string }>(
    `SELECT COUNT(*)::text AS total ${from} ${where}`,
    values,
  )
  const total = Number(totalResult.rows[0]?.total ?? 0)
  const pageCount = Math.max(1, Math.ceil(total / PAGE_SIZE))
  const page = Math.min(input.page ?? 1, pageCount)
  const listValues = [...values, PAGE_SIZE, (page - 1) * PAGE_SIZE]
  const result = await pool.query<SessionListRow>(
    `SELECT sessions.id, sessions.status, sessions.protocol, sessions.created_at, sessions.connected_at,
            sessions.ended_at, sessions.end_reason,
            users.username_normalized AS user_username, users.display_name AS user_display_name,
            COALESCE(accounts.username, 'Deleted account') AS account_username,
            COALESCE(target_servers.name, 'Deleted target') AS target_name,
            COALESCE(safes.name, 'Deleted safe') AS safe_name
       ${from}
       ${where}
      ORDER BY sessions.created_at DESC
      LIMIT $${listValues.length - 1} OFFSET $${listValues.length}`,
    listValues,
  )

  return {
    items: result.rows.map((row) => ({
      id: row.id,
      status: row.status,
      protocol: row.protocol,
      createdAt: row.created_at.toISOString(),
      connectedAt: row.connected_at?.toISOString() ?? null,
      endedAt: row.ended_at?.toISOString() ?? null,
      endReason: row.end_reason,
      userUsername: row.user_username,
      userDisplayName: row.user_display_name,
      accountUsername: row.account_username,
      targetName: row.target_name,
      safeName: row.safe_name,
      live: LIVE_STATUSES.includes(row.status as (typeof LIVE_STATUSES)[number]),
    })),
    page,
    pageSize: PAGE_SIZE,
    total,
  }
}

export async function loadSessionInput(
  pool: Pool,
  sessionId: string,
): Promise<{ status: 200; items: SessionInputEvent[] } | { status: 404; message: string }> {
  const loaded = await listSessionInput(pool, sessionId)
  if (!loaded.found) {
    return { status: 404, message: 'Unknown session.' }
  }
  return { status: 200, items: loaded.items }
}

export async function terminatePrivilegedSession(
  pool: Pool,
  input: {
    sessionId: string
    actorId: string
    requestId: string
    sourceIp: string | null
  },
): Promise<{ status: 200 } | { status: 404 | 409; message: string }> {
  const loaded = await pool.query<{
    id: string
    status: string
    account_id: string | null
    safe_id: string | null
    lease_id: string | null
  }>(
    `SELECT sessions.id, sessions.status, sessions.account_id, sessions.lease_id, accounts.safe_id
       FROM sessions
       LEFT JOIN accounts ON accounts.id = sessions.account_id
      WHERE sessions.id = $1`,
    [input.sessionId],
  )
  const session = loaded.rows[0]
  if (!session) {
    return { status: 404, message: 'Unknown session.' }
  }
  if (!LIVE_STATUSES.includes(session.status as (typeof LIVE_STATUSES)[number])) {
    return { status: 409, message: 'Only a live session can be terminated.' }
  }

  const closedLive = await terminateLiveSession(input.sessionId, {
    actorId: input.actorId,
    requestId: input.requestId,
    sourceIp: input.sourceIp,
  })
  if (closedLive) {
    return { status: 200 }
  }

  const client = await pool.connect()
  try {
    await client.query('BEGIN')
    const updated = await client.query<{ id: string; account_id: string | null; lease_id: string | null }>(
      `UPDATE sessions
          SET status = 'closed',
              ended_at = NOW(),
              end_reason = 'ADMIN_TERMINATED',
              last_activity_at = NOW()
        WHERE id = $1
          AND status IN ('requested', 'connecting', 'active', 'closing')
        RETURNING id, account_id, lease_id`,
      [input.sessionId],
    )
    const closed = updated.rows[0]
    if (!closed) {
      await client.query('ROLLBACK')
      return { status: 409, message: 'Only a live session can be terminated.' }
    }
    if (closed.lease_id && closed.account_id) {
      await client.query(`DELETE FROM account_leases WHERE account_id = $1 AND lease_id = $2`, [
        closed.account_id,
        closed.lease_id,
      ])
    }
    await writeAuditEvent(client, {
      actorId: input.actorId,
      actorType: 'user',
      action: 'session.terminated',
      outcome: 'success',
      requestId: input.requestId,
      sourceIp: input.sourceIp,
      reasonCode: 'ADMIN_TERMINATED',
      safeId: session.safe_id,
      accountId: closed.account_id,
      sessionId: closed.id,
    })
    await client.query('COMMIT')
    return { status: 200 }
  } catch (error) {
    await client.query('ROLLBACK')
    throw error
  } finally {
    client.release()
  }
}
