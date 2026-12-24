import { Router } from 'express'
import type { Pool } from 'pg'
import { z } from 'zod'
import type { AppConfig } from '../../config/env.js'
import { errorBody } from '../../http/errors.js'
import { writeAuditEvent } from '../audit/write.js'
import { requireAdministrator, requireSession } from '../auth/guard.js'

const createRoleSchema = z
  .object({
    name: z
      .string()
      .trim()
      .min(2)
      .max(32)
      .regex(/^[A-Za-z0-9][A-Za-z0-9 _-]*$/, 'Role name is invalid.'),
  })
  .strict()

type RoleRow = {
  id: string
  name: string
  built_in: boolean
}

export function createRoleRouter(pool: Pool, config: AppConfig): Router {
  const router = Router()

  router.get('/', async (req, res) => {
    const requestId = res.locals.requestId as string

    try {
      const session = await requireSession(pool, config, req, res)
      if (!session || !requireAdministrator(session, res)) {
        return
      }

      const result = await pool.query<RoleRow>(
        `SELECT id, name, built_in
           FROM roles
          ORDER BY built_in DESC, name_normalized ASC`,
      )

      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({
        data: result.rows.map((row) => ({
          id: row.id,
          name: row.name,
          builtIn: row.built_in,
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

      const parsed = createRoleSchema.safeParse(req.body)
      if (!parsed.success) {
        res.status(400).json(errorBody('INVALID_REQUEST', 'Enter a valid role name.', requestId))
        return
      }

      const name = parsed.data.name
      const nameNormalized = name.toLowerCase()
      const client = await pool.connect()

      try {
        await client.query('BEGIN')
        const existing = await client.query<RoleRow>(
          `SELECT id, name, built_in
             FROM roles
            WHERE name_normalized = $1`,
          [nameNormalized],
        )

        if (existing.rows[0]) {
          await client.query('COMMIT')
          res.setHeader('Cache-Control', 'no-store')
          res.status(200).json({
            data: {
              id: existing.rows[0].id,
              name: existing.rows[0].name,
              builtIn: existing.rows[0].built_in,
            },
          })
          return
        }

        const created = await client.query<RoleRow>(
          `INSERT INTO roles (name, name_normalized, built_in)
           VALUES ($1, $2, FALSE)
           RETURNING id, name, built_in`,
          [name, nameNormalized],
        )

        await writeAuditEvent(client, {
          actorId: session.id,
          actorType: 'user',
          action: 'role.create',
          outcome: 'success',
          requestId,
          sourceIp: req.ip ?? null,
          reasonCode: null,
        })
        await client.query('COMMIT')

        const role = created.rows[0]
        if (!role) {
          throw new Error('Role insert returned no row.')
        }
        res.setHeader('Cache-Control', 'no-store')
        res.status(201).json({
          data: {
            id: role.id,
            name: role.name,
            builtIn: role.built_in,
          },
        })
      } catch (error) {
        await client.query('ROLLBACK')
        throw error
      } finally {
        client.release()
      }
    } catch {
      res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
    }
  })

  return router
}
