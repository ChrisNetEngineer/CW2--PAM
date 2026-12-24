import type { Pool, PoolClient } from 'pg'

type Queryable = Pool | PoolClient

export type HostIdentityRecordResult = 'recorded' | 'matched' | 'mismatch'

export async function recordHostIdentityOnFirstSuccess(
  db: Queryable,
  targetId: string,
  observedIdentity: string,
): Promise<HostIdentityRecordResult> {
  const identity = observedIdentity.trim()
  if (identity.length < 1 || identity.length > 255) {
    throw new Error('Observed host identity is invalid.')
  }

  const current = await db.query<{ host_identity: string | null }>(
    `SELECT host_identity FROM target_servers WHERE id = $1 FOR UPDATE`,
    [targetId],
  )
  const stored = current.rows[0]?.host_identity ?? null
  if (stored === null) {
    await db.query(
      `UPDATE target_servers
          SET host_identity = $2,
              updated_at = NOW()
        WHERE id = $1
          AND host_identity IS NULL`,
      [targetId, identity],
    )
    return 'recorded'
  }
  if (stored === identity) {
    return 'matched'
  }
  return 'mismatch'
}
