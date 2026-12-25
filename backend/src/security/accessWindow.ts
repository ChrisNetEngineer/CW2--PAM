import type { Pool } from 'pg'

export const accessTimeZone = 'Asia/Singapore'

export const accountAccessOpenSql = `(
  accounts.access_start IS NULL
  OR (
    CASE
      WHEN accounts.access_start <= accounts.access_end THEN
        (NOW() AT TIME ZONE '${accessTimeZone}')::time BETWEEN accounts.access_start AND accounts.access_end
      ELSE
        (NOW() AT TIME ZONE '${accessTimeZone}')::time >= accounts.access_start
        OR (NOW() AT TIME ZONE '${accessTimeZone}')::time <= accounts.access_end
    END
  )
)`

export function formatAccessTime(value: string | Date | null): string | null {
  if (!value) {
    return null
  }
  if (value instanceof Date) {
    const hours = String(value.getUTCHours()).padStart(2, '0')
    const minutes = String(value.getUTCMinutes()).padStart(2, '0')
    return `${hours}:${minutes}`
  }
  return value.slice(0, 5)
}

export function accessWindowMessage(start: string | null, end: string | null): string {
  if (!start || !end) {
    return 'This account can be used at any time.'
  }
  return `This account can be used from ${start} to ${end}.`
}

export async function accountAccessOpen(pool: Pool, accountId: string): Promise<boolean> {
  const result = await pool.query<{ open: boolean }>(
    `SELECT ${accountAccessOpenSql} AS open
       FROM accounts
      WHERE accounts.id = $1`,
    [accountId],
  )
  return result.rows[0]?.open ?? false
}
