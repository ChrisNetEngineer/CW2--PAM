import argon2 from 'argon2'
import { Router } from 'express'
import type { Pool } from 'pg'
import { z } from 'zod'
import type { AppConfig } from '../../config/env.js'
import { errorBody } from '../../http/errors.js'
import { writeAuditEvent } from '../audit/write.js'
import { requireAdministrator, requireSession } from '../auth/guard.js'
import { resetUserMfa } from '../auth/mfa.js'

const createUserSchema = z
  .object({
    username: z
      .string()
      .trim()
      .min(3)
      .max(64)
      .regex(/^[a-z0-9._-]+$/i),
    displayName: z.string().trim().min(1).max(128),
    role: z.string().trim().min(2).max(32),
    initialPassword: z.string().min(15).max(256),
  })
  .strict()

const updateUserSchema = z
  .object({
    enabled: z.boolean().optional(),
    role: z.string().trim().min(2).max(32).optional(),
  })
  .strict()
  .refine((value) => value.enabled !== undefined || value.role !== undefined, {
    message: 'No changes submitted.',
  })

type UserRow = {
  id: string
  username_normalized: string
  display_name: string
  role: string
  enabled: boolean
  must_change_password: boolean
  last_login_at: Date | null
}

function createUserValidationMessage(error: z.ZodError): string {
  const field = error.issues[0]?.path[0]
  if (field === 'username') {
    return 'Username must be 3 to 64 characters and use only letters, numbers, dots, underscores, or hyphens.'
  }
  if (field === 'displayName') {
    return 'Enter a display name.'
  }
  if (field === 'role') {
    return 'Select a role.'
  }
  if (field === 'initialPassword') {
    return 'Initial password must be at least 15 characters.'
  }
  return 'Check the username, display name, role, and password.'
}

function publicUser(row: UserRow) {
  return {
    id: row.id,
    username: row.username_normalized,
    displayName: row.display_name,
    role: row.role,
    enabled: row.enabled,
    mustChangePassword: row.must_change_password,
    lastLoginAt: row.last_login_at?.toISOString() ?? null,
  }
}

async function findRoleId(pool: Pool, roleName: string): Promise<string | null> {
  const result = await pool.query<{ id: string }>(
    `SELECT id FROM roles WHERE name_normalized = $1`,
    [roleName.trim().toLowerCase()],
  )
  return result.rows[0]?.id ?? null
}

async function countEnabledAdministrators(pool: Pool, excludeUserId?: string): Promise<number> {
  const result = await pool.query<{ count: string }>(
    `SELECT COUNT(*)::text AS count
       FROM users
       JOIN roles ON roles.id = users.role_id
      WHERE roles.name_normalized = 'administrator'
        AND users.enabled = TRUE
        AND ($1::uuid IS NULL OR users.id <> $1)`,
    [excludeUserId ?? null],
  )
  return Number(result.rows[0]?.count ?? 0)
}

export function createUserRouter(pool: Pool, config: AppConfig): Router {
  const router = Router()

  router.get('/', async (req, res) => {
    const requestId = res.locals.requestId as string

    try {
      const session = await requireSession(pool, config, req, res)
      if (!session || !requireAdministrator(session, res)) {
        return
      }

      const pageSize = 5
      const requestedPage = z.coerce.number().int().min(1).safeParse(req.query.page ?? 1)
      if (!requestedPage.success) {
        res.status(400).json(errorBody('INVALID_REQUEST', 'Unknown page.', requestId))
        return
      }

      const totalResult = await pool.query<{ total: string }>(`SELECT COUNT(*)::text AS total FROM users`)
      const total = Number(totalResult.rows[0]?.total ?? 0)
      const pageCount = Math.max(1, Math.ceil(total / pageSize))
      const page = Math.min(requestedPage.data, pageCount)
      const result = await pool.query<UserRow>(
        `SELECT users.id, users.username_normalized, users.display_name, roles.name AS role,
                users.enabled, users.must_change_password, users.last_login_at
           FROM users
           JOIN roles ON roles.id = users.role_id
          ORDER BY users.username_normalized ASC
          LIMIT $1 OFFSET $2`,
        [pageSize, (page - 1) * pageSize],
      )

      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({
        data: {
          items: result.rows.map(publicUser),
          page,
          pageSize,
          total,
        },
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

      const parsed = createUserSchema.safeParse(req.body)
      if (!parsed.success) {
        res.status(400).json(errorBody('INVALID_REQUEST', createUserValidationMessage(parsed.error), requestId))
        return
      }

      const roleId = await findRoleId(pool, parsed.data.role)
      if (!roleId) {
        res.status(400).json(errorBody('INVALID_REQUEST', 'That role does not exist. Add the role first.', requestId))
        return
      }

      const passwordHash = await argon2.hash(parsed.data.initialPassword, {
        type: argon2.argon2id,
        memoryCost: 19456,
        timeCost: 2,
        parallelism: 1,
      })

      const client = await pool.connect()
      try {
        await client.query('BEGIN')
        const created = await client.query<UserRow>(
          `INSERT INTO users (
             username_normalized, display_name, password_hash, role_id, enabled, must_change_password
           ) VALUES ($1, $2, $3, $4, TRUE, TRUE)
           RETURNING id, username_normalized, display_name,
                     (SELECT name FROM roles WHERE id = $4) AS role,
                     enabled, must_change_password, last_login_at`,
          [
            parsed.data.username.toLowerCase(),
            parsed.data.displayName,
            passwordHash,
            roleId,
          ],
        )

        await writeAuditEvent(client, {
          actorId: session.id,
          actorType: 'user',
          action: 'user.create',
          outcome: 'success',
          requestId,
          sourceIp: req.ip ?? null,
          reasonCode: null,
        })
        await client.query('COMMIT')

        const createdUser = created.rows[0]
        if (!createdUser) {
          throw new Error('User insert returned no row.')
        }

        res.setHeader('Cache-Control', 'no-store')
        res.status(201).json({ data: publicUser(createdUser) })
      } catch (error) {
        await client.query('ROLLBACK')
        if (typeof error === 'object' && error && 'code' in error && error.code === '23505') {
          res.status(409).json(errorBody('CONFLICT', 'That username is already in use.', requestId))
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
    const userId = req.params.id

    if (!z.string().uuid().safeParse(userId).success) {
      res.status(400).json(errorBody('INVALID_REQUEST', 'Unknown user.', requestId))
      return
    }

    try {
      const session = await requireSession(pool, config, req, res, { requireCsrf: true })
      if (!session || !requireAdministrator(session, res)) {
        return
      }

      const parsed = updateUserSchema.safeParse(req.body)
      if (!parsed.success) {
        res.status(400).json(errorBody('INVALID_REQUEST', 'Check the role and status changes.', requestId))
        return
      }

      const current = await pool.query<UserRow & { role_id: string }>(
        `SELECT users.id, users.username_normalized, users.display_name, roles.name AS role,
                users.enabled, users.must_change_password, users.last_login_at, users.role_id
           FROM users
           JOIN roles ON roles.id = users.role_id
          WHERE users.id = $1`,
        [userId],
      )
      const user = current.rows[0]
      if (!user) {
        res.status(404).json(errorBody('NOT_FOUND', 'Unknown user.', requestId))
        return
      }

      const nextEnabled = parsed.data.enabled ?? user.enabled
      let nextRoleId = user.role_id
      let nextRoleName = user.role

      if (parsed.data.role) {
        const role = await pool.query<{ id: string; name: string }>(
          `SELECT id, name FROM roles WHERE name_normalized = $1`,
          [parsed.data.role.toLowerCase()],
        )
        if (!role.rows[0]) {
          res.status(400).json(errorBody('INVALID_REQUEST', 'That role does not exist. Add the role first.', requestId))
          return
        }
        nextRoleId = role.rows[0].id
        nextRoleName = role.rows[0].name
      }

      const disablingSelf = user.id === session.id && nextEnabled === false
      const removingLastAdmin =
        user.role === 'administrator' &&
        user.enabled &&
        (nextEnabled === false || nextRoleName !== 'administrator') &&
        (await countEnabledAdministrators(pool, user.id)) === 0

      if (disablingSelf || removingLastAdmin) {
        res.status(409).json(
          errorBody('CONFLICT', 'The last enabled administrator cannot be disabled or reassigned.', requestId),
        )
        return
      }

      const roleChanged = nextRoleId !== user.role_id
      const statusChanged = nextEnabled !== user.enabled
      const client = await pool.connect()

      try {
        await client.query('BEGIN')
        const updated = await client.query<UserRow>(
          `UPDATE users
              SET enabled = $2,
                  role_id = $3,
                  auth_version = CASE WHEN $4::boolean THEN auth_version + 1 ELSE auth_version END,
                  updated_at = NOW()
            WHERE id = $1
            RETURNING id, username_normalized, display_name,
                      (SELECT name FROM roles WHERE id = $3) AS role,
                      enabled, must_change_password, last_login_at`,
          [user.id, nextEnabled, nextRoleId, roleChanged || statusChanged],
        )

        if (roleChanged || statusChanged) {
          await client.query(
            `UPDATE web_auth_sessions
                SET revoked_at = NOW()
              WHERE user_id = $1
                AND revoked_at IS NULL`,
            [user.id],
          )
        }

        if (statusChanged) {
          await writeAuditEvent(client, {
            actorId: session.id,
            actorType: 'user',
            action: nextEnabled ? 'user.enable' : 'user.disable',
            outcome: 'success',
            requestId,
            sourceIp: req.ip ?? null,
            reasonCode: null,
          })
        }

        if (roleChanged) {
          await writeAuditEvent(client, {
            actorId: session.id,
            actorType: 'user',
            action: 'user.role_change',
            outcome: 'success',
            requestId,
            sourceIp: req.ip ?? null,
            reasonCode: null,
          })
        }

        await client.query('COMMIT')
        const updatedUser = updated.rows[0]
        if (!updatedUser) {
          throw new Error('User update returned no row.')
        }

        res.setHeader('Cache-Control', 'no-store')
        res.status(200).json({ data: publicUser(updatedUser) })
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

  router.post('/:id/mfa/reset', async (req, res) => {
    const requestId = res.locals.requestId as string
    const userId = req.params.id

    if (!z.string().uuid().safeParse(userId).success) {
      res.status(400).json(errorBody('INVALID_REQUEST', 'Unknown user.', requestId))
      return
    }

    try {
      const session = await requireSession(pool, config, req, res, { requireCsrf: true })
      if (!session || !requireAdministrator(session, res)) {
        return
      }

      const result = await resetUserMfa(pool, {
        userId,
        actorId: session.id,
        requestId,
        sourceIp: req.ip ?? null,
      })

      if (result === 'self') {
        res.status(409).json(errorBody('CONFLICT', 'You cannot reset your own authenticator.', requestId))
        return
      }
      if (result === 'missing') {
        res.status(404).json(errorBody('NOT_FOUND', 'Unknown user.', requestId))
        return
      }

      res.setHeader('Cache-Control', 'no-store')
      res.status(204).send()
    } catch {
      if (!res.headersSent) {
        res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
      }
    }
  })

  router.delete('/:id', async (req, res) => {
    const requestId = res.locals.requestId as string
    const userId = req.params.id

    if (!z.string().uuid().safeParse(userId).success) {
      res.status(400).json(errorBody('INVALID_REQUEST', 'Unknown user.', requestId))
      return
    }

    try {
      const session = await requireSession(pool, config, req, res, { requireCsrf: true })
      if (!session || !requireAdministrator(session, res)) {
        return
      }

      const current = await pool.query<UserRow>(
        `SELECT users.id, users.username_normalized, users.display_name, roles.name AS role,
                users.enabled, users.must_change_password, users.last_login_at
           FROM users
           JOIN roles ON roles.id = users.role_id
          WHERE users.id = $1`,
        [userId],
      )
      const user = current.rows[0]
      if (!user) {
        res.status(404).json(errorBody('NOT_FOUND', 'Unknown user.', requestId))
        return
      }

      if (user.id === session.id) {
        res.status(409).json(errorBody('CONFLICT', 'You cannot delete your own account.', requestId))
        return
      }

      if (
        user.role === 'administrator' &&
        user.enabled &&
        (await countEnabledAdministrators(pool, user.id)) === 0
      ) {
        res.status(409).json(errorBody('CONFLICT', 'The last enabled administrator cannot be deleted.', requestId))
        return
      }

      const blockers = await pool.query<{ blocked: boolean }>(
        `SELECT EXISTS (
           SELECT 1 FROM safes WHERE created_by = $1
           UNION ALL
           SELECT 1 FROM safe_members WHERE user_id = $1 OR granted_by = $1
           UNION ALL
           SELECT 1 FROM safe_role_grants WHERE granted_by = $1
           UNION ALL
           SELECT 1 FROM accounts WHERE created_by = $1
           UNION ALL
           SELECT 1 FROM account_leases WHERE owner_id = $1
           UNION ALL
           SELECT 1 FROM sessions WHERE user_id = $1
         ) AS blocked`,
        [user.id],
      )

      if (blockers.rows[0]?.blocked) {
        res.status(409).json(
          errorBody(
            'CONFLICT',
            'This user cannot be deleted because related records exist. Disable the account instead.',
            requestId,
          ),
        )
        return
      }

      const client = await pool.connect()
      try {
        await client.query('BEGIN')
        await client.query(
          `DELETE FROM session_tickets
            WHERE user_id = $1
               OR auth_session_id IN (SELECT id FROM web_auth_sessions WHERE user_id = $1)`,
          [user.id],
        )
        await client.query(`DELETE FROM web_auth_sessions WHERE user_id = $1`, [user.id])
        await client.query(`DELETE FROM users WHERE id = $1`, [user.id])
        await writeAuditEvent(client, {
          actorId: session.id,
          actorType: 'user',
          action: 'user.delete',
          outcome: 'success',
          requestId,
          sourceIp: req.ip ?? null,
          reasonCode: null,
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

  return router
}
