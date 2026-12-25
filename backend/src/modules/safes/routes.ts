import { Router } from 'express'
import type { Pool } from 'pg'
import { z } from 'zod'
import type { AppConfig } from '../../config/env.js'
import { errorBody } from '../../http/errors.js'
import { writeAuditEvent } from '../audit/write.js'
import { requireAdministrator, requireSession } from '../auth/guard.js'
import { canSeeSafe, deleteSafe, hasLiveAccountUse } from '../inventory/remove.js'

const createSafeSchema = z
  .object({
    name: z.string().trim().min(1).max(128),
    description: z.string().trim().max(512).optional().default(''),
  })
  .strict()

const memberGrantSchema = z
  .object({
    see: z.boolean(),
    showPassword: z.boolean(),
    connect: z.boolean(),
  })
  .strict()
  .refine((value) => value.see || value.showPassword || value.connect, {
    message: 'Select at least one permission.',
  })
  .refine((value) => value.see || (!value.showPassword && !value.connect), {
    message: 'See permission is required before show password or connect.',
  })

type SafeRow = {
  id: string
  name: string
  description: string
  status: string
  can_read: boolean
  can_show_password: boolean
  can_connect: boolean
  member_count: string
  role_count: string
}

type MemberRow = {
  user_id: string
  username_normalized: string
  display_name: string
  enabled: boolean
  can_read: boolean
  can_show_password: boolean
  can_connect: boolean
}

type RoleGrantRow = {
  role_id: string
  name: string
  can_read: boolean
  can_show_password: boolean
  can_connect: boolean
}

function publicSafe(row: SafeRow) {
  return {
    id: row.id,
    name: row.name,
    description: row.description,
    status: row.status,
    memberCount: Number(row.member_count),
    roleCount: Number(row.role_count),
    permissions: {
      see: row.can_read,
      showPassword: row.can_show_password,
      connect: row.can_connect,
    },
  }
}

function publicRoleGrant(row: RoleGrantRow) {
  return {
    roleId: row.role_id,
    name: row.name,
    permissions: {
      see: row.can_read,
      showPassword: row.can_show_password,
      connect: row.can_connect,
    },
  }
}

function publicMember(row: MemberRow) {
  return {
    userId: row.user_id,
    username: row.username_normalized,
    displayName: row.display_name,
    enabled: row.enabled,
    permissions: {
      see: row.can_read,
      showPassword: row.can_show_password,
      connect: row.can_connect,
    },
  }
}

export function createSafeRouter(pool: Pool, config: AppConfig): Router {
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
      const visibleSafeSql = `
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
           $2::boolean
           OR COALESCE(safe_members.can_read, FALSE)
           OR COALESCE(safe_role_grants.can_read, FALSE)
         )`
      const totalResult = await pool.query<{ total: string }>(
        `SELECT COUNT(*)::text AS total ${visibleSafeSql}`,
        [session.id, administrator],
      )
      const total = Number(totalResult.rows[0]?.total ?? 0)
      const pageCount = Math.max(1, Math.ceil(total / pageSize))
      const page = Math.min(requestedPage.data, pageCount)
      const result = await pool.query<SafeRow>(
        `SELECT safes.id, safes.name, safes.description, safes.status,
                (COALESCE(safe_members.can_read, FALSE) OR COALESCE(safe_role_grants.can_read, FALSE)) AS can_read,
                (COALESCE(safe_members.can_show_password, FALSE) OR COALESCE(safe_role_grants.can_show_password, FALSE)) AS can_show_password,
                (COALESCE(safe_members.can_connect, FALSE) OR COALESCE(safe_role_grants.can_connect, FALSE)) AS can_connect,
                (SELECT COUNT(*)::text FROM safe_members members WHERE members.safe_id = safes.id) AS member_count,
                (SELECT COUNT(*)::text FROM safe_role_grants grants WHERE grants.safe_id = safes.id) AS role_count
           ${visibleSafeSql}
          ORDER BY safes.name ASC
          LIMIT $3 OFFSET $4`,
        [session.id, administrator, pageSize, (page - 1) * pageSize],
      )

      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({
        data: {
          items: result.rows.map(publicSafe),
          page,
          pageSize,
          total,
        },
      })
    } catch {
      res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
    }
  })

  router.get('/assignable-users', async (req, res) => {
    const requestId = res.locals.requestId as string

    try {
      const session = await requireSession(pool, config, req, res)
      if (!session || !requireAdministrator(session, res)) {
        return
      }

      const result = await pool.query<{ id: string; username_normalized: string; display_name: string }>(
        `SELECT id, username_normalized, display_name
           FROM users
          WHERE enabled = TRUE
          ORDER BY username_normalized ASC`,
      )

      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({
        data: result.rows.map((row) => ({
          id: row.id,
          username: row.username_normalized,
          displayName: row.display_name,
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

      const parsed = createSafeSchema.safeParse(req.body)
      if (!parsed.success) {
        res.status(400).json(errorBody('INVALID_REQUEST', 'Enter a safe name.', requestId))
        return
      }

      const client = await pool.connect()
      try {
        await client.query('BEGIN')
        const created = await client.query<{ id: string; name: string; description: string; status: string }>(
          `INSERT INTO safes (name, description, created_by)
           VALUES ($1, $2, $3)
           RETURNING id, name, description, status`,
          [parsed.data.name, parsed.data.description, session.id],
        )
        const safe = created.rows[0]
        if (!safe) {
          throw new Error('Safe insert returned no row.')
        }

        await writeAuditEvent(client, {
          actorId: session.id,
          actorType: 'user',
          action: 'safe.create',
          outcome: 'success',
          requestId,
          sourceIp: req.ip ?? null,
          reasonCode: null,
          safeId: safe.id,
        })
        await client.query('COMMIT')

        res.setHeader('Cache-Control', 'no-store')
        res.status(201).json({
          data: {
            id: safe.id,
            name: safe.name,
            description: safe.description,
            status: safe.status,
            memberCount: 0,
            roleCount: 0,
            permissions: { see: false, showPassword: false, connect: false },
          },
        })
      } catch (error) {
        await client.query('ROLLBACK')
        if (typeof error === 'object' && error && 'code' in error && error.code === '23505') {
          res.status(409).json(errorBody('CONFLICT', 'That safe name is already in use.', requestId))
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

  router.get('/:id/members', async (req, res) => {
    const requestId = res.locals.requestId as string
    const safeId = req.params.id

    if (!z.string().uuid().safeParse(safeId).success) {
      res.status(404).json(errorBody('NOT_FOUND', 'Unknown safe.', requestId))
      return
    }

    try {
      const session = await requireSession(pool, config, req, res)
      if (!session || !requireAdministrator(session, res)) {
        return
      }

      const safe = await pool.query<{ id: string }>(`SELECT id FROM safes WHERE id = $1 AND status = 'active'`, [safeId])
      if (!safe.rows[0]) {
        res.status(404).json(errorBody('NOT_FOUND', 'Unknown safe.', requestId))
        return
      }

      const result = await pool.query<MemberRow>(
        `SELECT users.id AS user_id, users.username_normalized, users.display_name, users.enabled,
                safe_members.can_read, safe_members.can_show_password, safe_members.can_connect
           FROM safe_members
           JOIN users ON users.id = safe_members.user_id
          WHERE safe_members.safe_id = $1
          ORDER BY users.username_normalized ASC`,
        [safeId],
      )

      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({ data: result.rows.map(publicMember) })
    } catch {
      res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
    }
  })

  router.put('/:id/members/:userId', async (req, res) => {
    const requestId = res.locals.requestId as string
    const safeId = req.params.id
    const userId = req.params.userId

    if (!z.string().uuid().safeParse(safeId).success || !z.string().uuid().safeParse(userId).success) {
      res.status(404).json(errorBody('NOT_FOUND', 'Unknown safe or user.', requestId))
      return
    }

    try {
      const session = await requireSession(pool, config, req, res, { requireCsrf: true })
      if (!session || !requireAdministrator(session, res)) {
        return
      }

      const parsed = memberGrantSchema.safeParse(req.body)
      if (!parsed.success) {
        res.status(400).json(
          errorBody(
            'INVALID_REQUEST',
            parsed.error.issues[0]?.message ?? 'Select see, show password, or connect permission.',
            requestId,
          ),
        )
        return
      }

      const safe = await pool.query<{ id: string }>(`SELECT id FROM safes WHERE id = $1 AND status = 'active'`, [safeId])
      if (!safe.rows[0]) {
        res.status(404).json(errorBody('NOT_FOUND', 'Unknown safe.', requestId))
        return
      }

      const user = await pool.query<{ id: string; enabled: boolean }>(
        `SELECT id, enabled FROM users WHERE id = $1`,
        [userId],
      )
      if (!user.rows[0]) {
        res.status(404).json(errorBody('NOT_FOUND', 'Unknown user.', requestId))
        return
      }
      if (!user.rows[0].enabled) {
        res.status(409).json(errorBody('CONFLICT', 'A disabled user cannot be assigned to a safe.', requestId))
        return
      }

      const client = await pool.connect()
      try {
        await client.query('BEGIN')
        const saved = await client.query<MemberRow>(
          `INSERT INTO safe_members (
             safe_id, user_id, can_read, can_show_password, can_connect, granted_by
           ) VALUES ($1, $2, $3, $4, $5, $6)
           ON CONFLICT (safe_id, user_id) DO UPDATE
             SET can_read = EXCLUDED.can_read,
                 can_show_password = EXCLUDED.can_show_password,
                 can_connect = EXCLUDED.can_connect,
                 granted_by = EXCLUDED.granted_by
           RETURNING user_id,
                     (SELECT username_normalized FROM users WHERE id = $2) AS username_normalized,
                     (SELECT display_name FROM users WHERE id = $2) AS display_name,
                     (SELECT enabled FROM users WHERE id = $2) AS enabled,
                     can_read, can_show_password, can_connect`,
          [safeId, userId, parsed.data.see, parsed.data.showPassword, parsed.data.connect, session.id],
        )

        await writeAuditEvent(client, {
          actorId: session.id,
          actorType: 'user',
          action: 'safe.member_grant',
          outcome: 'success',
          requestId,
          sourceIp: req.ip ?? null,
          reasonCode: null,
          safeId,
        })
        await client.query('COMMIT')

        const member = saved.rows[0]
        if (!member) {
          throw new Error('Safe member upsert returned no row.')
        }

        res.setHeader('Cache-Control', 'no-store')
        res.status(200).json({ data: publicMember(member) })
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

  router.delete('/:id/members/:userId', async (req, res) => {
    const requestId = res.locals.requestId as string
    const safeId = req.params.id
    const userId = req.params.userId

    if (!z.string().uuid().safeParse(safeId).success || !z.string().uuid().safeParse(userId).success) {
      res.status(404).json(errorBody('NOT_FOUND', 'Unknown safe or user.', requestId))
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
        const removed = await client.query(
          `DELETE FROM safe_members
            WHERE safe_id = $1
              AND user_id = $2`,
          [safeId, userId],
        )
        if (removed.rowCount !== 1) {
          await client.query('ROLLBACK')
          res.status(404).json(errorBody('NOT_FOUND', 'That user is not assigned to this safe.', requestId))
          return
        }

        await writeAuditEvent(client, {
          actorId: session.id,
          actorType: 'user',
          action: 'safe.member_remove',
          outcome: 'success',
          requestId,
          sourceIp: req.ip ?? null,
          reasonCode: null,
          safeId,
        })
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

  router.get('/:id/role-grants', async (req, res) => {
    const requestId = res.locals.requestId as string
    const safeId = req.params.id

    if (!z.string().uuid().safeParse(safeId).success) {
      res.status(404).json(errorBody('NOT_FOUND', 'Unknown safe.', requestId))
      return
    }

    try {
      const session = await requireSession(pool, config, req, res)
      if (!session || !requireAdministrator(session, res)) {
        return
      }

      const safe = await pool.query<{ id: string }>(`SELECT id FROM safes WHERE id = $1 AND status = 'active'`, [safeId])
      if (!safe.rows[0]) {
        res.status(404).json(errorBody('NOT_FOUND', 'Unknown safe.', requestId))
        return
      }

      const result = await pool.query<RoleGrantRow>(
        `SELECT roles.id AS role_id, roles.name,
                safe_role_grants.can_read, safe_role_grants.can_show_password, safe_role_grants.can_connect
           FROM safe_role_grants
           JOIN roles ON roles.id = safe_role_grants.role_id
          WHERE safe_role_grants.safe_id = $1
          ORDER BY roles.name_normalized ASC`,
        [safeId],
      )

      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({ data: result.rows.map(publicRoleGrant) })
    } catch {
      res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
    }
  })

  router.put('/:id/role-grants/:roleId', async (req, res) => {
    const requestId = res.locals.requestId as string
    const safeId = req.params.id
    const roleId = req.params.roleId

    if (!z.string().uuid().safeParse(safeId).success || !z.string().uuid().safeParse(roleId).success) {
      res.status(404).json(errorBody('NOT_FOUND', 'Unknown safe or role.', requestId))
      return
    }

    try {
      const session = await requireSession(pool, config, req, res, { requireCsrf: true })
      if (!session || !requireAdministrator(session, res)) {
        return
      }

      const parsed = memberGrantSchema.safeParse(req.body)
      if (!parsed.success) {
        res.status(400).json(
          errorBody(
            'INVALID_REQUEST',
            parsed.error.issues[0]?.message ?? 'Select see, show password, or connect permission.',
            requestId,
          ),
        )
        return
      }

      const safe = await pool.query<{ id: string }>(`SELECT id FROM safes WHERE id = $1 AND status = 'active'`, [safeId])
      if (!safe.rows[0]) {
        res.status(404).json(errorBody('NOT_FOUND', 'Unknown safe.', requestId))
        return
      }

      const role = await pool.query<{ id: string }>(`SELECT id FROM roles WHERE id = $1`, [roleId])
      if (!role.rows[0]) {
        res.status(404).json(errorBody('NOT_FOUND', 'Unknown role.', requestId))
        return
      }

      const client = await pool.connect()
      try {
        await client.query('BEGIN')
        const saved = await client.query<RoleGrantRow>(
          `INSERT INTO safe_role_grants (
             safe_id, role_id, can_read, can_show_password, can_connect, granted_by
           ) VALUES ($1, $2, $3, $4, $5, $6)
           ON CONFLICT (safe_id, role_id) DO UPDATE
             SET can_read = EXCLUDED.can_read,
                 can_show_password = EXCLUDED.can_show_password,
                 can_connect = EXCLUDED.can_connect,
                 granted_by = EXCLUDED.granted_by
           RETURNING role_id,
                     (SELECT name FROM roles WHERE id = $2) AS name,
                     can_read, can_show_password, can_connect`,
          [safeId, roleId, parsed.data.see, parsed.data.showPassword, parsed.data.connect, session.id],
        )

        await writeAuditEvent(client, {
          actorId: session.id,
          actorType: 'user',
          action: 'safe.role_grant',
          outcome: 'success',
          requestId,
          sourceIp: req.ip ?? null,
          reasonCode: null,
          safeId,
        })
        await client.query('COMMIT')

        const grant = saved.rows[0]
        if (!grant) {
          throw new Error('Safe role grant upsert returned no row.')
        }

        res.setHeader('Cache-Control', 'no-store')
        res.status(200).json({ data: publicRoleGrant(grant) })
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

  router.delete('/:id/role-grants/:roleId', async (req, res) => {
    const requestId = res.locals.requestId as string
    const safeId = req.params.id
    const roleId = req.params.roleId

    if (!z.string().uuid().safeParse(safeId).success || !z.string().uuid().safeParse(roleId).success) {
      res.status(404).json(errorBody('NOT_FOUND', 'Unknown safe or role.', requestId))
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
        const removed = await client.query(
          `DELETE FROM safe_role_grants
            WHERE safe_id = $1
              AND role_id = $2`,
          [safeId, roleId],
        )
        if (removed.rowCount !== 1) {
          await client.query('ROLLBACK')
          res.status(404).json(errorBody('NOT_FOUND', 'That role is not assigned to this safe.', requestId))
          return
        }

        await writeAuditEvent(client, {
          actorId: session.id,
          actorType: 'user',
          action: 'safe.role_remove',
          outcome: 'success',
          requestId,
          sourceIp: req.ip ?? null,
          reasonCode: null,
          safeId,
        })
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

  router.delete('/:id', async (req, res) => {
    const requestId = res.locals.requestId as string
    const safeId = req.params.id

    if (!z.string().uuid().safeParse(safeId).success) {
      res.status(404).json(errorBody('NOT_FOUND', 'Unknown safe.', requestId))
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
        const current = await client.query<{ id: string; name: string }>(
          `SELECT id, name FROM safes WHERE id = $1 AND status = 'active' FOR UPDATE`,
          [safeId],
        )
        const safe = current.rows[0]
        if (!safe || !(await canSeeSafe(client, session.id, session.role === 'administrator', safeId))) {
          await client.query('ROLLBACK')
          res.status(404).json(errorBody('NOT_FOUND', 'Unknown safe.', requestId))
          return
        }

        const accounts = await client.query<{ id: string }>(`SELECT id FROM accounts WHERE safe_id = $1`, [safeId])
        if (await hasLiveAccountUse(client, accounts.rows.map((row) => row.id))) {
          await client.query('ROLLBACK')
          res.status(409).json(
            errorBody('CONFLICT', 'Disconnect the active session before deleting this safe.', requestId),
          )
          return
        }

        await writeAuditEvent(client, {
          actorId: session.id,
          actorType: 'user',
          action: 'safe.delete',
          outcome: 'success',
          requestId,
          sourceIp: req.ip ?? null,
          reasonCode: null,
          safeId,
          metadata: { name: safe.name },
        })
        await deleteSafe(client, safeId)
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
