import type { Pool } from 'pg'
import type { SessionUser } from '../auth/session.js'

export type ChartSlice = {
  key: string
  label: string
  value: number
}

export type DashboardSummary = {
  counts: {
    users: number
    safes: number
    accounts: number
    activeSessions: number
  }
  charts: {
    accountCredentials: ChartSlice[]
    sessionStatuses: ChartSlice[]
    sessionsByDay: ChartSlice[]
    usersByRole: ChartSlice[]
  }
}

type CountRow = {
  users: string
  safes: string
  accounts: string
  active_sessions: string
}

type GroupRow = {
  key: string
  value: string
}

const EMPTY_CHARTS: DashboardSummary['charts'] = {
  accountCredentials: [],
  sessionStatuses: [],
  sessionsByDay: [],
  usersByRole: [],
}

const CREDENTIAL_LABELS: Record<string, string> = {
  verified: 'Verified',
  unverified: 'Unverified',
  rotation_pending: 'Rotation pending',
  unknown: 'Unknown',
}

const SESSION_BUCKETS = [
  { key: 'live', label: 'Live' },
  { key: 'closed', label: 'Closed' },
  { key: 'failed', label: 'Failed' },
  { key: 'interrupted', label: 'Interrupted' },
] as const

function roleLabel(name: string): string {
  return name === 'administrator' ? 'Administrator' : name
}

function fillCounts(keys: Array<{ key: string; label: string }>, rows: GroupRow[]): ChartSlice[] {
  const values = new Map(rows.map((row) => [row.key, Number(row.value)]))
  return keys.map((item) => ({
    key: item.key,
    label: item.label,
    value: values.get(item.key) ?? 0,
  }))
}

function safeTimeZone(value: string | undefined): string {
  if (!value) {
    return 'UTC'
  }
  try {
    Intl.DateTimeFormat('en', { timeZone: value })
    return value
  } catch {
    return 'UTC'
  }
}

async function loadAdminCharts(pool: Pool, timeZone: string): Promise<DashboardSummary['charts']> {
  const [credentials, sessions, days, roles] = await Promise.all([
    pool.query<GroupRow>(
      `SELECT credential_state AS key, COUNT(*)::text AS value
         FROM accounts
        WHERE status <> 'archived'
        GROUP BY credential_state`,
    ),
    pool.query<GroupRow>(
      `SELECT CASE
                WHEN status IN ('requested', 'connecting', 'active', 'closing') THEN 'live'
                ELSE status
              END AS key,
              COUNT(*)::text AS value
         FROM sessions
        GROUP BY 1`,
    ),
    pool.query<GroupRow>(
      `SELECT to_char(day, 'YYYY-MM-DD') AS key,
              COUNT(sessions.id)::text AS value
         FROM generate_series(
                ((NOW() AT TIME ZONE $1)::date - INTERVAL '6 days'),
                (NOW() AT TIME ZONE $1)::date,
                INTERVAL '1 day'
              ) AS day
         LEFT JOIN sessions
           ON (sessions.created_at AT TIME ZONE $1)::date = day::date
        GROUP BY day
        ORDER BY day`,
      [timeZone],
    ),
    pool.query<GroupRow>(
      `SELECT roles.name AS key, COUNT(*)::text AS value
         FROM users
         JOIN roles ON roles.id = users.role_id
        WHERE users.enabled = TRUE
        GROUP BY roles.name
        ORDER BY COUNT(*) DESC, roles.name`,
    ),
  ])

  const credentialKeys = ['verified', 'unverified', 'rotation_pending', 'unknown']
    .filter((key) => credentials.rows.some((row) => row.key === key) || key === 'verified' || key === 'unverified')
    .map((key) => ({ key, label: CREDENTIAL_LABELS[key] ?? key }))

  return {
    accountCredentials: fillCounts(credentialKeys, credentials.rows),
    sessionStatuses: fillCounts([...SESSION_BUCKETS], sessions.rows),
    sessionsByDay: days.rows.map((row) => ({
      key: row.key,
      label: row.key,
      value: Number(row.value),
    })),
    usersByRole: roles.rows.map((row) => ({
      key: row.key,
      label: roleLabel(row.key),
      value: Number(row.value),
    })),
  }
}

export async function loadDashboardSummary(
  pool: Pool,
  user: SessionUser,
  timeZone?: string,
): Promise<DashboardSummary> {
  const counts =
    user.role === 'administrator'
      ? await pool.query<CountRow>(
          `SELECT
             (SELECT COUNT(*) FROM users WHERE enabled = TRUE) AS users,
             (SELECT COUNT(*) FROM safes WHERE status = 'active') AS safes,
             (SELECT COUNT(*) FROM accounts WHERE status <> 'archived') AS accounts,
             (SELECT COUNT(*) FROM sessions WHERE status IN ('requested', 'connecting', 'active')) AS active_sessions`,
        )
      : await pool.query<CountRow>(
          `SELECT
             0::bigint AS users,
             (SELECT COUNT(*)
                FROM safes
                JOIN users ON users.id = $1
                LEFT JOIN safe_members
                  ON safe_members.safe_id = safes.id
                 AND safe_members.user_id = users.id
                LEFT JOIN safe_role_grants
                  ON safe_role_grants.safe_id = safes.id
                 AND safe_role_grants.role_id = users.role_id
               WHERE safes.status = 'active'
                 AND (
                   COALESCE(safe_members.can_read, FALSE)
                   OR COALESCE(safe_role_grants.can_read, FALSE)
                 )) AS safes,
             (SELECT COUNT(*)
                FROM accounts
                JOIN users ON users.id = $1
                LEFT JOIN safe_members
                  ON safe_members.safe_id = accounts.safe_id
                 AND safe_members.user_id = users.id
                LEFT JOIN safe_role_grants
                  ON safe_role_grants.safe_id = accounts.safe_id
                 AND safe_role_grants.role_id = users.role_id
               WHERE accounts.status <> 'archived'
                 AND (
                   COALESCE(safe_members.can_read, FALSE)
                   OR COALESCE(safe_role_grants.can_read, FALSE)
                 )) AS accounts,
             (SELECT COUNT(*)
                FROM sessions
               WHERE user_id = $1
                 AND status IN ('requested', 'connecting', 'active')) AS active_sessions`,
          [user.id],
        )

  const countRow = counts.rows[0]

  return {
    counts: {
      users: Number(countRow?.users ?? 0),
      safes: Number(countRow?.safes ?? 0),
      accounts: Number(countRow?.accounts ?? 0),
      activeSessions: Number(countRow?.active_sessions ?? 0),
    },
    charts: user.role === 'administrator' ? await loadAdminCharts(pool, safeTimeZone(timeZone)) : EMPTY_CHARTS,
  }
}
