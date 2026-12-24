import { Router } from 'express'
import type { Pool } from 'pg'
import { z } from 'zod'
import type { AppConfig } from '../../config/env.js'
import { errorBody } from '../../http/errors.js'
import { requireAdministrator, requireSession } from '../auth/guard.js'

const PAGE_SIZE = 8

const querySchema = z
  .object({
    page: z.coerce.number().int().min(1).optional(),
    action: z.string().trim().min(1).max(64).optional(),
    outcome: z.enum(['success', 'failure', 'denied']).optional(),
    actor: z.string().trim().min(1).max(64).optional(),
  })
  .strict()

type AuditRow = {
  id: string
  occurred_at: Date
  action: string
  outcome: string
  reason_code: string | null
  source_ip: string | null
  actor_type: string
  actor_username: string | null
  actor_display_name: string | null
  safe_name: string | null
  account_username: string | null
  metadata: Record<string, string> | null
}

export function createAuditRouter(pool: Pool, config: AppConfig): Router {
  const router = Router()

  router.get('/', async (req, res) => {
    const requestId = res.locals.requestId as string
    const parsed = querySchema.safeParse({
      ...(typeof req.query.page === 'string' && req.query.page ? { page: req.query.page } : {}),
      ...(typeof req.query.action === 'string' && req.query.action ? { action: req.query.action } : {}),
      ...(typeof req.query.outcome === 'string' && req.query.outcome ? { outcome: req.query.outcome } : {}),
      ...(typeof req.query.actor === 'string' && req.query.actor ? { actor: req.query.actor } : {}),
    })
    if (!parsed.success) {
      res.status(400).json(errorBody('INVALID_REQUEST', 'Check the audit filters.', requestId))
      return
    }

    try {
      const session = await requireSession(pool, config, req, res)
      if (!session || !requireAdministrator(session, res)) {
        return
      }

      const filters: string[] = []
      const values: Array<string | number> = []

      if (parsed.data.action) {
        values.push(parsed.data.action)
        filters.push(`audit_events.action = $${values.length}`)
      }
      if (parsed.data.outcome) {
        values.push(parsed.data.outcome)
        filters.push(`audit_events.outcome = $${values.length}`)
      }
      if (parsed.data.actor) {
        values.push(`%${parsed.data.actor.replace(/[\\%_]/g, (character) => `\\${character}`)}%`)
        filters.push(
          `(users.username_normalized ILIKE $${values.length} ESCAPE '\\' OR users.display_name ILIKE $${values.length} ESCAPE '\\')`,
        )
      }

      const where = filters.length > 0 ? `WHERE ${filters.join(' AND ')}` : ''
      const totalResult = await pool.query<{ total: string }>(
        `SELECT COUNT(*)::text AS total
           FROM audit_events
           LEFT JOIN users ON users.id = audit_events.actor_id
           ${where}`,
        values,
      )
      const total = Number(totalResult.rows[0]?.total ?? 0)
      const pageCount = Math.max(1, Math.ceil(total / PAGE_SIZE))
      const page = Math.min(parsed.data.page ?? 1, pageCount)

      const listValues = [...values, PAGE_SIZE, (page - 1) * PAGE_SIZE]
      const result = await pool.query<AuditRow>(
        `SELECT audit_events.id, audit_events.occurred_at, audit_events.action, audit_events.outcome,
                audit_events.reason_code, audit_events.source_ip::text AS source_ip, audit_events.actor_type,
                users.username_normalized AS actor_username, users.display_name AS actor_display_name,
                safes.name AS safe_name, accounts.username AS account_username, audit_events.metadata
           FROM audit_events
           LEFT JOIN users ON users.id = audit_events.actor_id
           LEFT JOIN safes ON safes.id = audit_events.safe_id
           LEFT JOIN accounts ON accounts.id = audit_events.account_id
           ${where}
          ORDER BY audit_events.occurred_at DESC
          LIMIT $${listValues.length - 1} OFFSET $${listValues.length}`,
        listValues,
      )

      const actions = await pool.query<{ action: string }>(
        `SELECT DISTINCT action FROM audit_events ORDER BY action ASC`,
      )

      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({
        data: {
          items: result.rows.map((row) => ({
            id: row.id,
            occurredAt: row.occurred_at.toISOString(),
            action: row.action,
            outcome: row.outcome,
            reasonCode: row.reason_code,
            sourceIp: row.source_ip,
            actorType: row.actor_type,
            actorUsername: row.actor_username,
            actorDisplayName: row.actor_display_name,
            safeName: row.safe_name,
            accountUsername: row.account_username,
            metadata: row.metadata ?? {},
          })),
          actions: actions.rows.map((row) => row.action),
          page,
          pageSize: PAGE_SIZE,
          total,
        },
      })
    } catch {
      res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
    }
  })

  return router
}
