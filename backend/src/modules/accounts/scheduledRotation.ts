import { randomUUID } from 'node:crypto'
import type { Pool } from 'pg'
import type { AppConfig } from '../../config/env.js'
import { recoverAccountIfNeeded } from './recover.js'
import { rotateManagedAccount } from './rotate.js'

const defaultRotationIntervalSeconds = 2592000
const retryDelay = "INTERVAL '1 hour'"

async function deferSiblingRotation(pool: Pool, accountId: string): Promise<void> {
  await pool.query(
    `UPDATE accounts
        SET next_rotation_at = NOW() + ${retryDelay},
            updated_at = NOW()
      WHERE purpose = 'managed'
        AND status <> 'archived'
        AND username = (SELECT username FROM accounts WHERE id = $1)
        AND target_id IN (
          SELECT target_servers.id
            FROM target_servers
           WHERE target_servers.address = (
             SELECT sibling_targets.address
               FROM accounts
               JOIN target_servers AS sibling_targets ON sibling_targets.id = accounts.target_id
              WHERE accounts.id = $1
           )
        )`,
    [accountId],
  )
}

export async function rotateDueAccounts(pool: Pool, config: AppConfig): Promise<void> {
  const due = await pool.query<{ id: string }>(
    `SELECT DISTINCT ON (target_servers.address, accounts.username) accounts.id
       FROM accounts
       JOIN target_servers ON target_servers.id = accounts.target_id
       JOIN platforms ON platforms.id = target_servers.platform_id
      WHERE accounts.purpose = 'managed'
        AND accounts.status = 'active'
        AND accounts.credential_state = 'verified'
        AND target_servers.enabled = TRUE
        AND platforms.rotation_enabled = TRUE
        AND COALESCE(
              accounts.next_rotation_at,
              COALESCE(accounts.last_rotated_at, accounts.created_at)
                + make_interval(secs => COALESCE(platforms.rotation_interval_seconds, $1))
            ) <= NOW()
        AND NOT EXISTS (
          SELECT 1
            FROM account_leases
            JOIN accounts AS leased_accounts ON leased_accounts.id = account_leases.account_id
            JOIN target_servers AS leased_targets ON leased_targets.id = leased_accounts.target_id
           WHERE leased_targets.address = target_servers.address
             AND leased_accounts.username = accounts.username
             AND leased_accounts.purpose = 'managed'
             AND account_leases.expires_at > NOW()
        )
      ORDER BY target_servers.address, accounts.username, accounts.id`,
    [defaultRotationIntervalSeconds],
  )

  for (const row of due.rows) {
    const requestId = randomUUID()
    const rotated = await rotateManagedAccount(pool, config, {
      accountId: row.id,
      actorId: null,
      requestId,
      sourceIp: null,
      trigger: 'scheduled',
    }).catch(() => ({ status: 409 as const, message: 'The target password could not be changed.' }))

    if (rotated.status === 200) {
      continue
    }
    if (rotated.status === 409 && rotated.message.includes('already being used')) {
      continue
    }
    await recoverAccountIfNeeded(pool, config, {
      accountId: row.id,
      actorId: null,
      requestId,
      sourceIp: null,
    }).catch(() => undefined)
    await deferSiblingRotation(pool, row.id).catch(() => undefined)
  }
}

export function startScheduledRotationLoop(pool: Pool, config: AppConfig): () => void {
  let running = false
  const tick = () => {
    if (running) {
      return
    }
    running = true
    void rotateDueAccounts(pool, config)
      .catch(() => undefined)
      .finally(() => {
        running = false
      })
  }
  tick()
  const timer = setInterval(tick, 60_000)
  timer.unref()
  return () => {
    clearInterval(timer)
  }
}
