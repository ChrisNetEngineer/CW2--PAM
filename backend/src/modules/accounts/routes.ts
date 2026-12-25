import { randomUUID } from 'node:crypto'
import { Router } from 'express'
import type { Pool } from 'pg'
import { z } from 'zod'
import type { AppConfig } from '../../config/env.js'
import { errorBody } from '../../http/errors.js'
import { encryptCredential } from '../../security/vault.js'
import { writeAuditEvent } from '../audit/write.js'
import { requireAdministrator, requireSession } from '../auth/guard.js'
import { canSeeSafe, deleteAccounts, hasLiveAccountUse } from '../inventory/remove.js'
import { rotateManagedAccount } from './rotate.js'
import { verifyManagedAccount } from './verify.js'

const createAccountSchema = z
  .object({
    safeId: z.string().uuid(),
    targetId: z.string().uuid(),
    username: z
      .string()
      .trim()
      .min(1)
      .max(128)
      .regex(/^[a-z_][a-z0-9._-]*$/i),
    password: z.string().min(1).max(256),
  })
  .strict()

const updateAccountSchema = z
  .object({
    status: z.enum(['active', 'disabled', 'archived']),
  })
  .strict()

type AccountRow = {
  id: string
  username: string
  status: string
  credential_state: string
  safe_id: string
  safe_name: string
  target_id: string
  target_name: string
  platform_name: string
  protocol: string
  last_verified_at: Date | null
  last_rotated_at: Date | null
  can_connect?: boolean
}

function publicAccount(row: AccountRow) {
  return {
    id: row.id,
    username: row.username,
    status: row.status,
    credentialState: row.credential_state,
    safeId: row.safe_id,
    safeName: row.safe_name,
    targetId: row.target_id,
    targetName: row.target_name,
    platformName: row.platform_name,
    protocol: row.protocol,
    lastVerifiedAt: row.last_verified_at?.toISOString() ?? null,
    lastRotatedAt: row.last_rotated_at?.toISOString() ?? null,
  }
}

const accountSelect = `
  accounts.id, accounts.username, accounts.status, accounts.credential_state,
  accounts.safe_id, safes.name AS safe_name,
  accounts.target_id, target_servers.name AS target_name,
  platforms.name AS platform_name, target_servers.protocol,
  accounts.last_verified_at, accounts.last_rotated_at
`

export function createAccountRouter(pool: Pool, config: AppConfig): Router {
  const router = Router()

  router.get('/', async (req, res) => {
    const requestId = res.locals.requestId as string

    try {
      const session = await requireSession(pool, config, req, res)
      if (!session) {
        return
      }

      const pageSize = 5
      const requestedPage = z.coerce.number().int().min(1).safeParse(req.query.page ?? 1)
      if (!requestedPage.success) {
        res.status(400).json(errorBody('INVALID_REQUEST', 'Unknown page.', requestId))
        return
      }

      const administrator = session.role === 'administrator'
      const archivedOnly = administrator && req.query.archived === '1'
      const visibleAccountSql = `
        FROM accounts
        JOIN safes ON safes.id = accounts.safe_id
        JOIN target_servers ON target_servers.id = accounts.target_id
        JOIN platforms ON platforms.id = target_servers.platform_id
        JOIN users ON users.id = $1
        LEFT JOIN safe_members
          ON safe_members.safe_id = accounts.safe_id
         AND safe_members.user_id = users.id
        LEFT JOIN safe_role_grants
          ON safe_role_grants.safe_id = accounts.safe_id
         AND safe_role_grants.role_id = users.role_id
       WHERE ${archivedOnly ? "accounts.status = 'archived'" : "accounts.status <> 'archived'"}
         AND safes.status = 'active'
         AND (
           $2::boolean
           OR COALESCE(safe_members.can_read, FALSE)
           OR COALESCE(safe_role_grants.can_read, FALSE)
         )`
      const totalResult = await pool.query<{ total: string }>(
        `SELECT COUNT(*)::text AS total ${visibleAccountSql}`,
        [session.id, administrator],
      )
      const total = Number(totalResult.rows[0]?.total ?? 0)
      const pageCount = Math.max(1, Math.ceil(total / pageSize))
      const page = Math.min(requestedPage.data, pageCount)
      const result = await pool.query<AccountRow>(
        `SELECT ${accountSelect},
                (
                  NOT $2::boolean
                  AND (
                    COALESCE(safe_members.can_connect, FALSE)
                    OR COALESCE(safe_role_grants.can_connect, FALSE)
                  )
                ) AS can_connect
           ${visibleAccountSql}
          ORDER BY safes.name ASC, accounts.username ASC
          LIMIT $3 OFFSET $4`,
        [session.id, administrator, pageSize, (page - 1) * pageSize],
      )

      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({
        data: {
          items: result.rows.map((row) => ({
            ...publicAccount(row),
            canConnect: Boolean(row.can_connect),
          })),
          page,
          pageSize,
          total,
        },
      })
    } catch {
      res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
    }
  })

  router.get('/assignable-safes', async (req, res) => {
    const requestId = res.locals.requestId as string

    try {
      const session = await requireSession(pool, config, req, res)
      if (!session || !requireAdministrator(session, res)) {
        return
      }

      const result = await pool.query<{ id: string; name: string }>(
        `SELECT id, name
           FROM safes
          WHERE status = 'active'
          ORDER BY name ASC`,
      )

      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({ data: result.rows })
    } catch {
      res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
    }
  })

  router.get('/assignable-targets', async (req, res) => {
    const requestId = res.locals.requestId as string

    try {
      const session = await requireSession(pool, config, req, res)
      if (!session || !requireAdministrator(session, res)) {
        return
      }

      const safeId = z.string().uuid().safeParse(req.query.safeId)
      if (!safeId.success) {
        res.status(400).json(errorBody('INVALID_REQUEST', 'Select an active safe.', requestId))
        return
      }

      const result = await pool.query<{
        id: string
        name: string
        address: string
        port: number
        protocol: string
        platform_name: string
      }>(
        `SELECT target_servers.id, target_servers.name, target_servers.address, target_servers.port,
                target_servers.protocol, platforms.name AS platform_name
           FROM target_servers
           JOIN platforms ON platforms.id = target_servers.platform_id
          WHERE target_servers.safe_id = $1
            AND target_servers.enabled = TRUE
            AND platforms.enabled = TRUE
            AND platforms.adapter_key IN ('debian_ssh', 'debian_xrdp')
          ORDER BY target_servers.name ASC`,
        [safeId.data],
      )

      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({
        data: result.rows.map((row) => ({
          id: row.id,
          name: row.name,
          address: row.address,
          port: row.port,
          protocol: row.protocol,
          platformName: row.platform_name,
        })),
      })
    } catch {
      res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
    }
  })

  router.post('/', async (req, res) => {
    const requestId = res.locals.requestId as string

    try {
      const session = await requireSession(pool, config, req, res, { requireCsrf: true })
      if (!session || !requireAdministrator(session, res)) {
        return
      }

      const parsed = createAccountSchema.safeParse(req.body)
      if (!parsed.success) {
        res.status(400).json(
          errorBody(
            'INVALID_REQUEST',
            'Check the safe, target, username, and password.',
            requestId,
          ),
        )
        return
      }

      const safe = await pool.query<{ id: string }>(
        `SELECT id FROM safes WHERE id = $1 AND status = 'active'`,
        [parsed.data.safeId],
      )
      if (!safe.rows[0]) {
        res.status(400).json(errorBody('INVALID_REQUEST', 'Select an active safe.', requestId))
        return
      }

      const target = await pool.query<{
        id: string
        safe_id: string
        enabled: boolean
        adapter_key: string
      }>(
        `SELECT target_servers.id, target_servers.safe_id, target_servers.enabled, platforms.adapter_key
           FROM target_servers
           JOIN platforms ON platforms.id = target_servers.platform_id
          WHERE target_servers.id = $1`,
        [parsed.data.targetId],
      )
      const targetRow = target.rows[0]
      if (!targetRow || !targetRow.enabled) {
        res.status(400).json(errorBody('INVALID_REQUEST', 'Select an enabled target.', requestId))
        return
      }
      if (targetRow.safe_id !== parsed.data.safeId) {
        res.status(400).json(errorBody('INVALID_REQUEST', 'The target does not belong to the selected safe.', requestId))
        return
      }
      if (targetRow.adapter_key !== 'debian_ssh' && targetRow.adapter_key !== 'debian_xrdp') {
        res.status(400).json(errorBody('INVALID_REQUEST', 'Select a Debian SSH or Debian XRDP target.', requestId))
        return
      }

      const accountId = randomUUID()
      const encrypted = encryptCredential(
        config.vault.key,
        config.vault.keyId,
        accountId,
        1,
        parsed.data.password,
      )

      const client = await pool.connect()
      try {
        await client.query('BEGIN')
        await client.query(
          `INSERT INTO accounts (
             id, safe_id, target_id, username, status, credential_state, created_by
           ) VALUES ($1, $2, $3, $4, 'active', 'unverified', $5)`,
          [accountId, parsed.data.safeId, parsed.data.targetId, parsed.data.username, session.id],
        )
        const credential = await client.query<{ id: string }>(
          `INSERT INTO credentials (
             account_id, version, key_id, ciphertext, nonce, auth_tag, state, activated_at
           ) VALUES ($1, 1, $2, $3, $4, $5, 'current', NOW())
           RETURNING id`,
          [accountId, encrypted.keyId, encrypted.ciphertext, encrypted.nonce, encrypted.authTag],
        )
        const credentialId = credential.rows[0]?.id
        if (!credentialId) {
          throw new Error('Credential insert returned no row.')
        }
        await client.query(
          `UPDATE accounts
              SET current_credential_id = $2,
                  updated_at = NOW()
            WHERE id = $1`,
          [accountId, credentialId],
        )
        const created = await client.query<AccountRow>(
          `SELECT ${accountSelect}
             FROM accounts
             JOIN safes ON safes.id = accounts.safe_id
             JOIN target_servers ON target_servers.id = accounts.target_id
             JOIN platforms ON platforms.id = target_servers.platform_id
            WHERE accounts.id = $1`,
          [accountId],
        )
        await writeAuditEvent(client, {
          actorId: session.id,
          actorType: 'user',
          action: 'account.create',
          outcome: 'success',
          requestId,
          sourceIp: req.ip ?? null,
          reasonCode: null,
          safeId: parsed.data.safeId,
          accountId,
        })
        await client.query('COMMIT')

        const account = created.rows[0]
        if (!account) {
          throw new Error('Account insert returned no row.')
        }

        res.setHeader('Cache-Control', 'no-store')
        res.status(201).json({ data: publicAccount(account) })
      } catch (error) {
        await client.query('ROLLBACK')
        if (typeof error === 'object' && error && 'code' in error && error.code === '23505') {
          res.status(409).json(
            errorBody('CONFLICT', 'That username is already enrolled on this target.', requestId),
          )
          return
        }
        throw error
      } finally {
        client.release()
      }
    } catch {
      if (!res.headersSent) {
        res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
      }
    }
  })

  router.post('/:id/verify', async (req, res) => {
    const requestId = res.locals.requestId as string
    const accountId = req.params.id

    if (!z.string().uuid().safeParse(accountId).success) {
      res.status(404).json(errorBody('NOT_FOUND', 'Unknown account.', requestId))
      return
    }

    try {
      const session = await requireSession(pool, config, req, res, { requireCsrf: true })
      if (!session) {
        return
      }

      if (session.role !== 'administrator') {
        const access = await pool.query<{ can_read: boolean; can_connect: boolean }>(
          `SELECT
             (
               COALESCE(safe_members.can_read, FALSE)
               OR COALESCE(safe_role_grants.can_read, FALSE)
             ) AS can_read,
             (
               COALESCE(safe_members.can_connect, FALSE)
               OR COALESCE(safe_role_grants.can_connect, FALSE)
             ) AS can_connect
             FROM accounts
             JOIN safes ON safes.id = accounts.safe_id
             JOIN users ON users.id = $1
             LEFT JOIN safe_members
               ON safe_members.safe_id = accounts.safe_id
              AND safe_members.user_id = users.id
             LEFT JOIN safe_role_grants
               ON safe_role_grants.safe_id = accounts.safe_id
              AND safe_role_grants.role_id = users.role_id
            WHERE accounts.id = $2
              AND accounts.status <> 'archived'
              AND safes.status = 'active'`,
          [session.id, accountId],
        )
        const permission = access.rows[0]
        if (!permission?.can_read) {
          res.status(404).json(errorBody('NOT_FOUND', 'Unknown account.', requestId))
          return
        }
        if (!permission.can_connect) {
          res.status(403).json(errorBody('FORBIDDEN', 'Connect permission is required to verify this account.', requestId))
          return
        }
      }

      const verified = await verifyManagedAccount(pool, config, {
        accountId,
        actorId: session.id,
        requestId,
        sourceIp: req.ip ?? null,
      })
      if (verified.status !== 200) {
        const code = verified.status === 404 ? 'NOT_FOUND' : verified.status === 409 ? 'CONFLICT' : 'INVALID_REQUEST'
        res.status(verified.status).json(errorBody(code, verified.message, requestId))
        return
      }

      const refreshed = await pool.query<AccountRow>(
        `SELECT ${accountSelect}
           FROM accounts
           JOIN safes ON safes.id = accounts.safe_id
           JOIN target_servers ON target_servers.id = accounts.target_id
           JOIN platforms ON platforms.id = target_servers.platform_id
          WHERE accounts.id = $1`,
        [accountId],
      )
      const account = refreshed.rows[0]
      if (!account) {
        res.status(404).json(errorBody('NOT_FOUND', 'Unknown account.', requestId))
        return
      }

      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({
        data: {
          account: publicAccount(account),
          result: verified.result.outcome,
          message: verified.result.message,
        },
      })
    } catch {
      if (!res.headersSent) {
        res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
      }
    }
  })

  router.post('/:id/rotate', async (req, res) => {
    const requestId = res.locals.requestId as string
    const accountId = req.params.id

    if (!z.string().uuid().safeParse(accountId).success) {
      res.status(404).json(errorBody('NOT_FOUND', 'Unknown account.', requestId))
      return
    }

    try {
      const session = await requireSession(pool, config, req, res, { requireCsrf: true })
      if (!session || !requireAdministrator(session, res)) {
        return
      }

      const rotated = await rotateManagedAccount(pool, config, {
        accountId,
        actorId: session.id,
        requestId,
        sourceIp: req.ip ?? null,
        trigger: 'manual',
      })
      if (rotated.status !== 200) {
        const code = rotated.status === 404 ? 'NOT_FOUND' : rotated.status === 409 ? 'CONFLICT' : 'INVALID_REQUEST'
        res.status(rotated.status).json(errorBody(code, rotated.message, requestId))
        return
      }

      const refreshed = await pool.query<AccountRow>(
        `SELECT ${accountSelect}
           FROM accounts
           JOIN safes ON safes.id = accounts.safe_id
           JOIN target_servers ON target_servers.id = accounts.target_id
           JOIN platforms ON platforms.id = target_servers.platform_id
          WHERE accounts.id = $1`,
        [accountId],
      )
      const account = refreshed.rows[0]
      if (!account) {
        res.status(404).json(errorBody('NOT_FOUND', 'Unknown account.', requestId))
        return
      }

      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({
        data: {
          account: publicAccount(account),
          message: 'The account password was changed.',
        },
      })
    } catch {
      if (!res.headersSent) {
        res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
      }
    }
  })

  router.patch('/:id', async (req, res) => {
    const requestId = res.locals.requestId as string
    const accountId = req.params.id

    if (!z.string().uuid().safeParse(accountId).success) {
      res.status(404).json(errorBody('NOT_FOUND', 'Unknown account.', requestId))
      return
    }

    try {
      const session = await requireSession(pool, config, req, res, { requireCsrf: true })
      if (!session || !requireAdministrator(session, res)) {
        return
      }

      const parsed = updateAccountSchema.safeParse(req.body)
      if (!parsed.success) {
        res.status(400).json(errorBody('INVALID_REQUEST', 'Choose whether the account is active, disabled, or archived.', requestId))
        return
      }

      const client = await pool.connect()
      try {
        await client.query('BEGIN')
        const current = await client.query<{ id: string; status: string; safe_id: string }>(
          `SELECT id, status, safe_id FROM accounts WHERE id = $1 FOR UPDATE`,
          [accountId],
        )
        const existing = current.rows[0]
        if (!existing) {
          await client.query('ROLLBACK')
          res.status(404).json(errorBody('NOT_FOUND', 'Unknown account.', requestId))
          return
        }
        if (existing.status === 'archived' && parsed.data.status !== 'active') {
          await client.query('ROLLBACK')
          res.status(400).json(errorBody('INVALID_REQUEST', 'Unarchive the account to restore it.', requestId))
          return
        }

        await client.query(
          `UPDATE accounts
              SET status = $2,
                  updated_at = NOW()
            WHERE id = $1`,
          [accountId, parsed.data.status],
        )
        const updated = await client.query<AccountRow>(
          `SELECT ${accountSelect}
             FROM accounts
             JOIN safes ON safes.id = accounts.safe_id
             JOIN target_servers ON target_servers.id = accounts.target_id
             JOIN platforms ON platforms.id = target_servers.platform_id
            WHERE accounts.id = $1`,
          [accountId],
        )
        const action =
          existing.status === 'archived' && parsed.data.status === 'active'
            ? 'account.unarchive'
            : parsed.data.status === 'archived'
              ? 'account.archive'
              : parsed.data.status === 'disabled'
                ? 'account.disable'
                : 'account.enable'
        await writeAuditEvent(client, {
          actorId: session.id,
          actorType: 'user',
          action,
          outcome: 'success',
          requestId,
          sourceIp: req.ip ?? null,
          reasonCode: null,
          safeId: existing.safe_id,
          accountId,
        })
        await client.query('COMMIT')

        const account = updated.rows[0]
        if (!account) {
          throw new Error('Account update returned no row.')
        }

        res.setHeader('Cache-Control', 'no-store')
        res.status(200).json({ data: publicAccount(account) })
      } catch (error) {
        await client.query('ROLLBACK')
        if (typeof error === 'object' && error && 'code' in error && error.code === '23505') {
          res.status(409).json(
            errorBody('CONFLICT', 'That username is already enrolled on this target.', requestId),
          )
          return
        }
        throw error
      } finally {
        client.release()
      }
    } catch {
      if (!res.headersSent) {
        res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
      }
    }
  })

  router.delete('/:id', async (req, res) => {
    const requestId = res.locals.requestId as string
    const accountId = req.params.id

    if (!z.string().uuid().safeParse(accountId).success) {
      res.status(404).json(errorBody('NOT_FOUND', 'Unknown account.', requestId))
      return
    }

    try {
      const session = await requireSession(pool, config, req, res, { requireCsrf: true })
      if (!session || !requireAdministrator(session, res)) {
        return
      }

      const client = await pool.connect()
      try {
        await client.query('BEGIN')
        const current = await client.query<{ id: string; username: string; safe_id: string; status: string }>(
          `SELECT id, username, safe_id, status FROM accounts WHERE id = $1 FOR UPDATE`,
          [accountId],
        )
        const account = current.rows[0]
        if (
          !account ||
          account.status === 'archived' ||
          !(await canSeeSafe(client, session.id, session.role === 'administrator', account.safe_id))
        ) {
          await client.query('ROLLBACK')
          res.status(404).json(errorBody('NOT_FOUND', 'Unknown account.', requestId))
          return
        }

        if (await hasLiveAccountUse(client, [accountId])) {
          await client.query('ROLLBACK')
          res.status(409).json(
            errorBody('CONFLICT', 'Disconnect the active session before deleting this account.', requestId),
          )
          return
        }

        await writeAuditEvent(client, {
          actorId: session.id,
          actorType: 'user',
          action: 'account.delete',
          outcome: 'success',
          requestId,
          sourceIp: req.ip ?? null,
          reasonCode: null,
          safeId: account.safe_id,
          accountId,
          metadata: { username: account.username },
        })
        await deleteAccounts(client, [accountId])
        await client.query('COMMIT')
        res.setHeader('Cache-Control', 'no-store')
        res.status(204).send()
      } catch (error) {
        await client.query('ROLLBACK')
        throw error
      } finally {
        client.release()
      }
    } catch {
      if (!res.headersSent) {
        res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
      }
    }
  })

  return router
}
