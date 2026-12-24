import type { PoolClient } from 'pg'

const LIVE_SESSION_STATUSES = ['requested', 'connecting', 'active', 'closing']

export async function canSeeSafe(
  client: PoolClient,
  actorId: string,
  administrator: boolean,
  safeId: string,
): Promise<boolean> {
  if (administrator) {
    const safe = await client.query<{ id: string }>(
      `SELECT id FROM safes WHERE id = $1 AND status = 'active'`,
      [safeId],
    )
    return Boolean(safe.rows[0])
  }

  const visible = await client.query<{ id: string }>(
    `SELECT safes.id
       FROM safes
       JOIN users ON users.id = $1
       LEFT JOIN safe_members
         ON safe_members.safe_id = safes.id
        AND safe_members.user_id = users.id
       LEFT JOIN safe_role_grants
         ON safe_role_grants.safe_id = safes.id
        AND safe_role_grants.role_id = users.role_id
      WHERE safes.id = $2
        AND safes.status = 'active'
        AND (
          COALESCE(safe_members.can_read, FALSE)
          OR COALESCE(safe_role_grants.can_read, FALSE)
        )`,
    [actorId, safeId],
  )
  return Boolean(visible.rows[0])
}

export async function hasLiveAccountUse(client: PoolClient, accountIds: string[]): Promise<boolean> {
  if (accountIds.length === 0) {
    return false
  }

  const live = await client.query<{ blocked: boolean }>(
    `SELECT EXISTS (
       SELECT 1
         FROM sessions
        WHERE account_id = ANY($1::uuid[])
          AND status = ANY($2::text[])
       UNION ALL
       SELECT 1
         FROM account_leases
        WHERE account_id = ANY($1::uuid[])
          AND expires_at > NOW()
     ) AS blocked`,
    [accountIds, LIVE_SESSION_STATUSES],
  )
  return Boolean(live.rows[0]?.blocked)
}

export async function deleteAccounts(client: PoolClient, accountIds: string[]): Promise<void> {
  if (accountIds.length === 0) {
    return
  }

  await client.query(`UPDATE accounts SET current_credential_id = NULL WHERE id = ANY($1::uuid[])`, [accountIds])
  await client.query(`DELETE FROM rotation_jobs WHERE account_id = ANY($1::uuid[])`, [accountIds])
  await client.query(`DELETE FROM credentials WHERE account_id = ANY($1::uuid[])`, [accountIds])
  await client.query(`DELETE FROM account_leases WHERE account_id = ANY($1::uuid[])`, [accountIds])
  await client.query(
    `DELETE FROM session_tickets
      WHERE session_id IN (SELECT id FROM sessions WHERE account_id = ANY($1::uuid[]))`,
    [accountIds],
  )
  await client.query(`DELETE FROM accounts WHERE id = ANY($1::uuid[])`, [accountIds])
}

export async function deleteTargets(client: PoolClient, targetIds: string[]): Promise<void> {
  if (targetIds.length === 0) {
    return
  }

  const accounts = await client.query<{ id: string }>(
    `SELECT id FROM accounts WHERE target_id = ANY($1::uuid[]) FOR UPDATE`,
    [targetIds],
  )
  await deleteAccounts(
    client,
    accounts.rows.map((row) => row.id),
  )
  await client.query(`DELETE FROM target_servers WHERE id = ANY($1::uuid[])`, [targetIds])
}

export async function deleteSafe(client: PoolClient, safeId: string): Promise<void> {
  const targets = await client.query<{ id: string }>(
    `SELECT id FROM target_servers WHERE safe_id = $1 FOR UPDATE`,
    [safeId],
  )
  await deleteTargets(
    client,
    targets.rows.map((row) => row.id),
  )
  const leftoverAccounts = await client.query<{ id: string }>(
    `SELECT id FROM accounts WHERE safe_id = $1 FOR UPDATE`,
    [safeId],
  )
  await deleteAccounts(
    client,
    leftoverAccounts.rows.map((row) => row.id),
  )
  await client.query(`DELETE FROM safe_members WHERE safe_id = $1`, [safeId])
  await client.query(`DELETE FROM safe_role_grants WHERE safe_id = $1`, [safeId])
  await client.query(`DELETE FROM safes WHERE id = $1`, [safeId])
}
