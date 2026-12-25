import { randomUUID } from 'node:crypto'
import { Router } from 'express'
import type { Pool } from 'pg'
import { z } from 'zod'
import type { AppConfig } from '../../config/env.js'
import { errorBody } from '../../http/errors.js'
import { accessWindowMessage, accountAccessOpenSql, formatAccessTime } from '../../security/accessWindow.js'
import { decryptCredential, encryptCredential } from '../../security/vault.js'
import { writeAuditEvent } from '../audit/write.js'
import { requireAdministrator, requireSession } from '../auth/guard.js'
import { canSeeSafe, deleteAccounts, hasLiveAccountUse } from '../inventory/remove.js'
import { reconcileManagedAccount } from './reconcile.js'
import { recoverAccountIfNeeded, recoverDueAccounts } from './recover.js'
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
    purpose: z.enum(['managed', 'reconcile']).optional(),
  })
  .strict()

const updateAccountSchema = z
  .object({
    status: z.enum(['active', 'disabled', 'archived']),
  })
  .strict()

const accessTimeSchema = z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/)

const accessWindowSchema = z
  .object({
    start: accessTimeSchema.nullable(),
    end: accessTimeSchema.nullable(),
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
  purpose: string
  last_verified_at: Date | null
  last_rotated_at: Date | null
  access_start: string | Date | null
  access_end: string | Date | null
  access_open?: boolean
  can_connect?: boolean
  can_show_password?: boolean
  can_reconcile?: boolean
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
    purpose: row.purpose === 'reconcile' ? 'reconcile' : 'managed',
    lastVerifiedAt: row.last_verified_at?.toISOString() ?? null,
    lastRotatedAt: row.last_rotated_at?.toISOString() ?? null,
    accessStart: formatAccessTime(row.access_start),
    accessEnd: formatAccessTime(row.access_end),
    accessOpen: row.access_open !== false,
  }
}

const accountSelect = `
  accounts.id, accounts.username, accounts.status, accounts.credential_state,
  accounts.safe_id, safes.name AS safe_name,
  accounts.target_id, target_servers.name AS target_name,
  platforms.name AS platform_name, target_servers.protocol, accounts.purpose,
  accounts.last_verified_at, accounts.last_rotated_at,
  accounts.access_start, accounts.access_end,
  ${accountAccessOpenSql} AS access_open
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
      if (!archivedOnly) {
        await recoverDueAccounts(pool, config).catch(() => undefined)
      }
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
         )
         AND ($2::boolean OR accounts.purpose = 'managed')`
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
                ) AS can_connect,
                (
                  NOT $2::boolean
                  AND (
                    COALESCE(safe_members.can_show_password, FALSE)
                    OR COALESCE(safe_role_grants.can_show_password, FALSE)
                  )
                ) AS can_show_password,
                (
                  $2::boolean
                  AND accounts.purpose = 'managed'
                  AND (
                    accounts.credential_state IN ('unknown', 'rotation_pending', 'unverified')
                    OR EXISTS (
                      SELECT 1 FROM credentials
                       WHERE credentials.account_id = accounts.id
                         AND credentials.state = 'pending'
                    )
                    OR (
                      SELECT rotation_jobs.status
                        FROM rotation_jobs
                       WHERE rotation_jobs.account_id = accounts.id
                       ORDER BY rotation_jobs.created_at DESC
                       LIMIT 1
                    ) = 'needs_recovery'
                  )
                  AND EXISTS (
                    SELECT 1
                      FROM accounts AS reconcile_accounts
                      JOIN target_servers AS reconcile_targets
                        ON reconcile_targets.id = reconcile_accounts.target_id
                     WHERE reconcile_targets.address = target_servers.address
                       AND reconcile_targets.protocol = 'SSH'
                       AND reconcile_accounts.purpose = 'reconcile'
                       AND reconcile_accounts.status = 'active'
                       AND reconcile_accounts.credential_state = 'verified'
                  )
                ) AS can_reconcile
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
            canShowPassword: Boolean(row.can_show_password),
            canReconcile: Boolean(row.can_reconcile),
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
      const purpose = parsed.data.purpose ?? 'managed'
      if (purpose === 'reconcile' && targetRow.adapter_key !== 'debian_ssh') {
        res.status(400).json(errorBody('INVALID_REQUEST', 'A reconciliation account must use a Debian SSH target.', requestId))
        return
      }
      if (purpose === 'reconcile') {
        const existing = await pool.query<{ id: string }>(
          `SELECT accounts.id
             FROM accounts
             JOIN target_servers ON target_servers.id = accounts.target_id
            WHERE target_servers.address = (
                    SELECT address FROM target_servers WHERE id = $1
                  )
              AND accounts.purpose = 'reconcile'
              AND accounts.status <> 'archived'
            LIMIT 1`,
          [parsed.data.targetId],
        )
        if (existing.rows[0]) {
          res.status(409).json(errorBody('CONFLICT', 'This server already has a reconciliation account.', requestId))
          return
        }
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
             id, safe_id, target_id, username, status, credential_state, purpose, created_by
           ) VALUES ($1, $2, $3, $4, 'active', 'unverified', $5, $6)`,
          [accountId, parsed.data.safeId, parsed.data.targetId, parsed.data.username, purpose, session.id],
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
                  next_rotation_at = CASE
                    WHEN purpose = 'managed' THEN NOW() + make_interval(secs => COALESCE(
                      (
                        SELECT platforms.rotation_interval_seconds
                          FROM target_servers
                          JOIN platforms ON platforms.id = target_servers.platform_id
                         WHERE target_servers.id = accounts.target_id
                      ),
                      2592000
                    ))
                    ELSE NULL
                  END,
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

  router.post('/:id/reveal', async (req, res) => {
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

      const loaded = await pool.query<{
        id: string
        safe_id: string
        status: string
        purpose: string
        can_read: boolean
        can_show_password: boolean
        access_open: boolean
        access_start: string | Date | null
        access_end: string | Date | null
        credential_id: string | null
        version: number | null
        key_id: string | null
        ciphertext: Buffer | null
        nonce: Buffer | null
        auth_tag: Buffer | null
      }>(
        `SELECT accounts.id, accounts.safe_id, accounts.status, accounts.purpose,
                (
                  COALESCE(safe_members.can_read, FALSE)
                  OR COALESCE(safe_role_grants.can_read, FALSE)
                ) AS can_read,
                (
                  COALESCE(safe_members.can_show_password, FALSE)
                  OR COALESCE(safe_role_grants.can_show_password, FALSE)
                ) AS can_show_password,
                ${accountAccessOpenSql} AS access_open,
                accounts.access_start, accounts.access_end,
                credentials.id AS credential_id, credentials.version, credentials.key_id,
                credentials.ciphertext, credentials.nonce, credentials.auth_tag
           FROM accounts
           JOIN safes ON safes.id = accounts.safe_id
           JOIN users ON users.id = $1
           LEFT JOIN safe_members
             ON safe_members.safe_id = accounts.safe_id
            AND safe_members.user_id = users.id
           LEFT JOIN safe_role_grants
             ON safe_role_grants.safe_id = accounts.safe_id
            AND safe_role_grants.role_id = users.role_id
           LEFT JOIN credentials ON credentials.id = accounts.current_credential_id
          WHERE accounts.id = $2
            AND accounts.status <> 'archived'
            AND safes.status = 'active'`,
        [session.id, accountId],
      )
      const account = loaded.rows[0]
      const administrator = session.role === 'administrator'
      if (!account || (!administrator && (!account.can_read || account.purpose === 'reconcile'))) {
        res.status(404).json(errorBody('NOT_FOUND', 'Unknown account.', requestId))
        return
      }
      if (administrator || !account.can_show_password) {
        const client = await pool.connect()
        try {
          await client.query('BEGIN')
          await writeAuditEvent(client, {
            actorId: session.id,
            actorType: 'user',
            action: 'account.reveal',
            outcome: 'denied',
            requestId,
            sourceIp: req.ip ?? null,
            reasonCode: administrator ? 'ADMINISTRATOR_FORBIDDEN' : 'SHOW_PASSWORD_REQUIRED',
            safeId: account.safe_id,
            accountId: account.id,
          })
          await client.query('COMMIT')
        } catch (error) {
          await client.query('ROLLBACK')
          throw error
        } finally {
          client.release()
        }
        res.status(403).json(
          errorBody(
            'FORBIDDEN',
            administrator
              ? 'Administrators cannot show account passwords.'
              : 'Show password permission is required for this account.',
            requestId,
          ),
        )
        return
      }
      if (!account.access_open) {
        const client = await pool.connect()
        try {
          await client.query('BEGIN')
          await writeAuditEvent(client, {
            actorId: session.id,
            actorType: 'user',
            action: 'account.reveal',
            outcome: 'denied',
            requestId,
            sourceIp: req.ip ?? null,
            reasonCode: 'OUTSIDE_ACCESS_WINDOW',
            safeId: account.safe_id,
            accountId: account.id,
          })
          await client.query('COMMIT')
        } catch (error) {
          await client.query('ROLLBACK')
          throw error
        } finally {
          client.release()
        }
        res.status(403).json(
          errorBody(
            'FORBIDDEN',
            accessWindowMessage(
              formatAccessTime(account.access_start),
              formatAccessTime(account.access_end),
            ),
            requestId,
          ),
        )
        return
      }
      if (
        !account.credential_id ||
        account.version === null ||
        !account.key_id ||
        !account.ciphertext ||
        !account.nonce ||
        !account.auth_tag
      ) {
        res.status(400).json(errorBody('INVALID_REQUEST', 'The account has no current credential.', requestId))
        return
      }
      if (account.key_id !== config.vault.keyId) {
        res.status(400).json(errorBody('INVALID_REQUEST', 'The stored credential cannot be decrypted with the current vault key.', requestId))
        return
      }

      let password = ''
      try {
        password = decryptCredential(config.vault.key, account.id, account.version, {
          keyId: account.key_id,
          nonce: account.nonce,
          ciphertext: account.ciphertext,
          authTag: account.auth_tag,
        })
        const client = await pool.connect()
        try {
          await client.query('BEGIN')
          await writeAuditEvent(client, {
            actorId: session.id,
            actorType: 'user',
            action: 'account.reveal',
            outcome: 'success',
            requestId,
            sourceIp: req.ip ?? null,
            reasonCode: null,
            safeId: account.safe_id,
            accountId: account.id,
          })
          await client.query('COMMIT')
        } catch (error) {
          await client.query('ROLLBACK')
          throw error
        } finally {
          client.release()
        }

        res.setHeader('Cache-Control', 'no-store')
        res.status(200).json({ data: { password } })
      } finally {
        password = ''
      }
    } catch {
      if (!res.headersSent) {
        res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
      }
    }
  })

  router.post('/:id/reconcile', async (req, res) => {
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

      const reconciled = await reconcileManagedAccount(pool, config, {
        accountId,
        actorId: session.id,
        requestId,
        sourceIp: req.ip ?? null,
      })
      if (reconciled.status !== 200) {
        const code = reconciled.status === 404 ? 'NOT_FOUND' : reconciled.status === 409 ? 'CONFLICT' : 'INVALID_REQUEST'
        res.status(reconciled.status).json(errorBody(code, reconciled.message, requestId))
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
          message: reconciled.message,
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
        await recoverAccountIfNeeded(pool, config, {
          accountId,
          actorId: session.id,
          requestId,
          sourceIp: req.ip ?? null,
        }).catch(() => undefined)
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

  router.patch('/:id/access', async (req, res) => {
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

      const parsed = accessWindowSchema.safeParse(req.body)
      if (!parsed.success || (parsed.data.start === null) !== (parsed.data.end === null)) {
        res.status(400).json(errorBody('INVALID_REQUEST', 'Choose a start time and an end time, or clear both.', requestId))
        return
      }
      if (parsed.data.start && parsed.data.end && parsed.data.start === parsed.data.end) {
        res.status(400).json(errorBody('INVALID_REQUEST', 'The start time and end time must be different.', requestId))
        return
      }

      const client = await pool.connect()
      try {
        await client.query('BEGIN')
        const current = await client.query<{ id: string; safe_id: string; purpose: string }>(
          `SELECT id, safe_id, purpose FROM accounts WHERE id = $1 AND status <> 'archived' FOR UPDATE`,
          [accountId],
        )
        const existing = current.rows[0]
        if (!existing || existing.purpose !== 'managed') {
          await client.query('ROLLBACK')
          res.status(404).json(errorBody('NOT_FOUND', 'Unknown account.', requestId))
          return
        }
        await client.query(
          `UPDATE accounts
              SET access_start = $2::time,
                  access_end = $3::time,
                  updated_at = NOW()
            WHERE id = $1`,
          [accountId, parsed.data.start, parsed.data.end],
        )
        await writeAuditEvent(client, {
          actorId: session.id,
          actorType: 'user',
          action: 'account.access',
          outcome: 'success',
          requestId,
          sourceIp: req.ip ?? null,
          reasonCode: parsed.data.start ? 'WINDOW_SET' : 'WINDOW_CLEARED',
          safeId: existing.safe_id,
          accountId,
          metadata: parsed.data.start && parsed.data.end ? { start: parsed.data.start, end: parsed.data.end } : {},
        })
        await client.query('COMMIT')
      } catch (error) {
        await client.query('ROLLBACK')
        throw error
      } finally {
        client.release()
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
          message: parsed.data.start
            ? accessWindowMessage(parsed.data.start, parsed.data.end)
            : 'This account can be used at any time.',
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
