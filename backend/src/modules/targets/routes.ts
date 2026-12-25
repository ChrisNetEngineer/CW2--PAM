import { Router } from 'express'
import type { Pool } from 'pg'
import { z } from 'zod'
import type { AppConfig } from '../../config/env.js'
import { errorBody } from '../../http/errors.js'
import { targetRegistrationError } from '../../security/targetAllowlist.js'
import { writeAuditEvent } from '../audit/write.js'
import { requireAdministrator, requireSession } from '../auth/guard.js'
import { canSeeSafe, deleteTargets, hasLiveAccountUse } from '../inventory/remove.js'

const createTargetSchema = z
  .object({
    name: z.string().trim().min(1).max(128),
    address: z.string().trim().min(1).max(255),
    port: z.number().int().min(1).max(65535),
    protocol: z.enum(['SSH', 'RDP']),
    platformId: z.string().uuid(),
    safeId: z.string().uuid(),
  })
  .strict()

const updateTargetSchema = z
  .object({
    enabled: z.boolean(),
  })
  .strict()

type TargetRow = {
  id: string
  name: string
  address: string
  port: number
  protocol: string
  platform_id: string
  platform_name: string
  safe_id: string
  safe_name: string
  host_identity: string | null
  enabled: boolean
}

function publicTarget(row: TargetRow) {
  return {
    id: row.id,
    name: row.name,
    address: row.address,
    port: row.port,
    protocol: row.protocol,
    platformId: row.platform_id,
    platformName: row.platform_name,
    safeId: row.safe_id,
    safeName: row.safe_name,
    hostIdentity: row.host_identity,
    enabled: row.enabled,
  }
}

export function createPlatformRouter(pool: Pool, config: AppConfig): Router {
  const router = Router()

  router.get('/', async (req, res) => {
    const requestId = res.locals.requestId as string

    try {
      const session = await requireSession(pool, config, req, res)
      if (!session || !requireAdministrator(session, res)) {
        return
      }

      const result = await pool.query<{
        id: string
        name: string
        protocol: string
        adapter_key: string
        enabled: boolean
      }>(
        `SELECT id, name, protocol, adapter_key, enabled
           FROM platforms
          WHERE enabled = TRUE
            AND adapter_key IN ('debian_ssh', 'debian_xrdp')
          ORDER BY name ASC`,
      )

      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({
        data: result.rows.map((row) => ({
          id: row.id,
          name: row.name,
          protocol: row.protocol,
          adapterKey: row.adapter_key,
          enabled: row.enabled,
        })),
      })
    } catch {
      res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
    }
  })

  return router
}

export function createTargetRouter(pool: Pool, config: AppConfig): Router {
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
      const visibleTargetSql = `
        FROM target_servers
        JOIN platforms ON platforms.id = target_servers.platform_id
        JOIN safes ON safes.id = target_servers.safe_id
        JOIN users ON users.id = $1
        LEFT JOIN safe_members
          ON safe_members.safe_id = target_servers.safe_id
         AND safe_members.user_id = users.id
        LEFT JOIN safe_role_grants
          ON safe_role_grants.safe_id = target_servers.safe_id
         AND safe_role_grants.role_id = users.role_id
       WHERE safes.status = 'active'
         AND (
           $2::boolean
           OR COALESCE(safe_members.can_read, FALSE)
           OR COALESCE(safe_role_grants.can_read, FALSE)
         )`
      const totalResult = await pool.query<{ total: string }>(
        `SELECT COUNT(*)::text AS total ${visibleTargetSql}`,
        [session.id, administrator],
      )
      const total = Number(totalResult.rows[0]?.total ?? 0)
      const pageCount = Math.max(1, Math.ceil(total / pageSize))
      const page = Math.min(requestedPage.data, pageCount)
      const result = await pool.query<TargetRow>(
        `SELECT target_servers.id, target_servers.name, target_servers.address, target_servers.port,
                target_servers.protocol, target_servers.platform_id, platforms.name AS platform_name,
                target_servers.safe_id, safes.name AS safe_name,
                target_servers.host_identity, target_servers.enabled
           ${visibleTargetSql}
          ORDER BY target_servers.name ASC
          LIMIT $3 OFFSET $4`,
        [session.id, administrator, pageSize, (page - 1) * pageSize],
      )

      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({
        data: {
          items: result.rows.map(publicTarget),
          page,
          pageSize,
          total,
        },
      })
    } catch {
      res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
    }
  })

  router.get('/allowlist', async (req, res) => {
    const requestId = res.locals.requestId as string

    try {
      const session = await requireSession(pool, config, req, res)
      if (!session || !requireAdministrator(session, res)) {
        return
      }

      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({
        data: {
          addresses: config.targetAllowlist,
          ports: config.targetAllowedPorts,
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

  router.post('/', async (req, res) => {
    const requestId = res.locals.requestId as string

    try {
      const session = await requireSession(pool, config, req, res, { requireCsrf: true })
      if (!session || !requireAdministrator(session, res)) {
        return
      }

      const parsed = createTargetSchema.safeParse(req.body)
      if (!parsed.success) {
        res.status(400).json(
          errorBody(
            'INVALID_REQUEST',
            'Check the target name, address, port, protocol, platform, and safe.',
            requestId,
          ),
        )
        return
      }

      const allowlistError = targetRegistrationError(
        parsed.data.address,
        parsed.data.port,
        parsed.data.protocol,
        config.targetAllowlist,
        config.targetAllowedPorts,
      )
      if (allowlistError) {
        res.status(400).json(errorBody('INVALID_REQUEST', allowlistError, requestId))
        return
      }

      const platform = await pool.query<{ id: string; protocol: string; enabled: boolean; adapter_key: string }>(
        `SELECT id, protocol, enabled, adapter_key FROM platforms WHERE id = $1`,
        [parsed.data.platformId],
      )
      if (
        !platform.rows[0] ||
        !platform.rows[0].enabled ||
        (platform.rows[0].adapter_key !== 'debian_ssh' && platform.rows[0].adapter_key !== 'debian_xrdp')
      ) {
        res.status(400).json(errorBody('INVALID_REQUEST', 'Select Debian SSH or Debian XRDP.', requestId))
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
      if (platform.rows[0].protocol !== parsed.data.protocol) {
        res.status(400).json(errorBody('INVALID_REQUEST', 'The platform does not match the selected protocol.', requestId))
        return
      }

      const client = await pool.connect()
      try {
        await client.query('BEGIN')
        const created = await client.query<TargetRow>(
          `INSERT INTO target_servers (
             name, address, port, protocol, platform_id, safe_id
           ) VALUES ($1, $2, $3, $4, $5, $6)
           RETURNING id, name, address, port, protocol, platform_id,
                     (SELECT name FROM platforms WHERE id = $5) AS platform_name,
                     safe_id, (SELECT name FROM safes WHERE id = $6) AS safe_name,
                     host_identity, enabled`,
          [
            parsed.data.name,
            parsed.data.address,
            parsed.data.port,
            parsed.data.protocol,
            parsed.data.platformId,
            parsed.data.safeId,
          ],
        )

        await writeAuditEvent(client, {
          actorId: session.id,
          actorType: 'user',
          action: 'target.create',
          outcome: 'success',
          requestId,
          sourceIp: req.ip ?? null,
          reasonCode: null,
          safeId: parsed.data.safeId,
        })
        await client.query('COMMIT')

        const target = created.rows[0]
        if (!target) {
          throw new Error('Target insert returned no row.')
        }

        res.setHeader('Cache-Control', 'no-store')
        res.status(201).json({ data: publicTarget(target) })
      } catch (error) {
        await client.query('ROLLBACK')
        if (typeof error === 'object' && error && 'code' in error && error.code === '23505') {
          res.status(409).json(
            errorBody('CONFLICT', 'That target name or address, protocol, and port is already registered.', requestId),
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

  router.patch('/:id', async (req, res) => {
    const requestId = res.locals.requestId as string
    const targetId = req.params.id

    if (!z.string().uuid().safeParse(targetId).success) {
      res.status(404).json(errorBody('NOT_FOUND', 'Unknown target.', requestId))
      return
    }

    try {
      const session = await requireSession(pool, config, req, res, { requireCsrf: true })
      if (!session || !requireAdministrator(session, res)) {
        return
      }

      const parsed = updateTargetSchema.safeParse(req.body)
      if (!parsed.success) {
        res.status(400).json(errorBody('INVALID_REQUEST', 'Choose whether the target is enabled.', requestId))
        return
      }

      const client = await pool.connect()
      try {
        await client.query('BEGIN')
        const updated = await client.query<TargetRow>(
          `UPDATE target_servers
              SET enabled = $2,
                  updated_at = NOW()
            WHERE id = $1
            RETURNING id, name, address, port, protocol, platform_id,
                      (SELECT name FROM platforms WHERE id = target_servers.platform_id) AS platform_name,
                      safe_id, (SELECT name FROM safes WHERE id = target_servers.safe_id) AS safe_name,
                      host_identity, enabled`,
          [targetId, parsed.data.enabled],
        )
        const target = updated.rows[0]
        if (!target) {
          await client.query('ROLLBACK')
          res.status(404).json(errorBody('NOT_FOUND', 'Unknown target.', requestId))
          return
        }

        await writeAuditEvent(client, {
          actorId: session.id,
          actorType: 'user',
          action: parsed.data.enabled ? 'target.enable' : 'target.disable',
          outcome: 'success',
          requestId,
          sourceIp: req.ip ?? null,
          reasonCode: null,
        })
        await client.query('COMMIT')

        res.setHeader('Cache-Control', 'no-store')
        res.status(200).json({ data: publicTarget(target) })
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

  router.delete('/:id', async (req, res) => {
    const requestId = res.locals.requestId as string
    const targetId = req.params.id

    if (!z.string().uuid().safeParse(targetId).success) {
      res.status(404).json(errorBody('NOT_FOUND', 'Unknown target.', requestId))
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
        const current = await client.query<{ id: string; name: string; safe_id: string }>(
          `SELECT id, name, safe_id FROM target_servers WHERE id = $1 FOR UPDATE`,
          [targetId],
        )
        const target = current.rows[0]
        if (!target || !(await canSeeSafe(client, session.id, session.role === 'administrator', target.safe_id))) {
          await client.query('ROLLBACK')
          res.status(404).json(errorBody('NOT_FOUND', 'Unknown target.', requestId))
          return
        }

        const accounts = await client.query<{ id: string }>(`SELECT id FROM accounts WHERE target_id = $1`, [targetId])
        if (await hasLiveAccountUse(client, accounts.rows.map((row) => row.id))) {
          await client.query('ROLLBACK')
          res.status(409).json(
            errorBody('CONFLICT', 'Disconnect the active session before deleting this target.', requestId),
          )
          return
        }

        await writeAuditEvent(client, {
          actorId: session.id,
          actorType: 'user',
          action: 'target.delete',
          outcome: 'success',
          requestId,
          sourceIp: req.ip ?? null,
          reasonCode: null,
          safeId: target.safe_id,
          metadata: { name: target.name },
        })
        await deleteTargets(client, [targetId])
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
