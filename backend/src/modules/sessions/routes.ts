import { Router } from 'express'
import type { Pool } from 'pg'
import { z } from 'zod'
import type { AppConfig } from '../../config/env.js'
import { errorBody } from '../../http/errors.js'
import { requireAdministrator, requireSession } from '../auth/guard.js'
import { listPrivilegedSessions, loadSessionInput, terminatePrivilegedSession } from './admin.js'
import { writeAuditEvent } from '../audit/write.js'
import { loadOwnedSession, requestPrivilegedSession } from './request.js'

const listQuerySchema = z
  .object({
    page: z.coerce.number().int().min(1).optional(),
    status: z.enum(['live', 'closed', 'failed', 'interrupted']).optional(),
    user: z.string().trim().min(1).max(64).optional(),
  })
  .strict()

const requestSchema = z
  .object({
    accountId: z.string().uuid(),
  })
  .strict()

export function createSessionRouter(pool: Pool, config: AppConfig): Router {
  const router = Router()

  router.get('/', async (req, res) => {
    const requestId = res.locals.requestId as string
    const parsed = listQuerySchema.safeParse({
      ...(typeof req.query.page === 'string' && req.query.page ? { page: req.query.page } : {}),
      ...(typeof req.query.status === 'string' && req.query.status ? { status: req.query.status } : {}),
      ...(typeof req.query.user === 'string' && req.query.user ? { user: req.query.user } : {}),
    })
    if (!parsed.success) {
      res.status(400).json(errorBody('INVALID_REQUEST', 'Check the session filters.', requestId))
      return
    }

    try {
      const session = await requireSession(pool, config, req, res)
      if (!session || !requireAdministrator(session, res)) {
        return
      }
      const result = await listPrivilegedSessions(pool, {
        ...(parsed.data.page ? { page: parsed.data.page } : {}),
        ...(parsed.data.status ? { status: parsed.data.status } : {}),
        ...(parsed.data.user ? { user: parsed.data.user } : {}),
      })
      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({ data: result })
    } catch {
      res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
    }
  })

  router.post('/', async (req, res) => {
    const requestId = res.locals.requestId as string
    const parsed = requestSchema.safeParse(req.body)
    if (!parsed.success) {
      res.status(400).json(errorBody('INVALID_REQUEST', 'Select an account to connect.', requestId))
      return
    }

    try {
      const session = await requireSession(pool, config, req, res, { requireCsrf: true })
      if (!session) {
        return
      }

      const requested = await requestPrivilegedSession(pool, config, {
        accountId: parsed.data.accountId,
        actorId: session.id,
        authSessionId: session.authSessionId,
        administrator: session.role === 'administrator',
        requestId,
        sourceIp: req.ip ?? null,
      })
      if (requested.status !== 200) {
        const code =
          requested.status === 404 ? 'NOT_FOUND' : requested.status === 409 ? 'CONFLICT' : requested.status === 403 ? 'FORBIDDEN' : 'INVALID_REQUEST'
        res.status(requested.status).json(errorBody(code, requested.message, requestId))
        return
      }

      res.setHeader('Cache-Control', 'no-store')
      res.status(201).json({ data: requested.session })
    } catch {
      if (!res.headersSent) {
        res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
      }
    }
  })

  router.get('/:id/input', async (req, res) => {
    const requestId = res.locals.requestId as string
    const sessionId = req.params.id
    if (!z.string().uuid().safeParse(sessionId).success) {
      res.status(404).json(errorBody('NOT_FOUND', 'Unknown session.', requestId))
      return
    }

    try {
      const session = await requireSession(pool, config, req, res)
      if (!session || !requireAdministrator(session, res)) {
        return
      }
      const loaded = await loadSessionInput(pool, sessionId)
      if (loaded.status !== 200) {
        res.status(loaded.status).json(errorBody('NOT_FOUND', loaded.message, requestId))
        return
      }
      if (req.query.view === '1') {
        const client = await pool.connect()
        try {
          await client.query('BEGIN')
          await writeAuditEvent(client, {
            actorId: session.id,
            actorType: 'user',
            action: 'session.input_viewed',
            outcome: 'success',
            requestId,
            sourceIp: req.ip ?? null,
            reasonCode: null,
            sessionId,
          })
          await client.query('COMMIT')
        } catch (error) {
          await client.query('ROLLBACK')
          throw error
        } finally {
          client.release()
        }
      }
      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({ data: { items: loaded.items } })
    } catch {
      if (!res.headersSent) {
        res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
      }
    }
  })

  router.post('/:id/terminate', async (req, res) => {
    const requestId = res.locals.requestId as string
    const sessionId = req.params.id
    if (!z.string().uuid().safeParse(sessionId).success) {
      res.status(404).json(errorBody('NOT_FOUND', 'Unknown session.', requestId))
      return
    }

    try {
      const session = await requireSession(pool, config, req, res, { requireCsrf: true })
      if (!session || !requireAdministrator(session, res)) {
        return
      }
      const terminated = await terminatePrivilegedSession(pool, {
        sessionId,
        actorId: session.id,
        requestId,
        sourceIp: req.ip ?? null,
      })
      if (terminated.status !== 200) {
        const code = terminated.status === 404 ? 'NOT_FOUND' : 'CONFLICT'
        res.status(terminated.status).json(errorBody(code, terminated.message, requestId))
        return
      }
      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({ data: { id: sessionId, status: 'closed' } })
    } catch {
      if (!res.headersSent) {
        res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
      }
    }
  })

  router.get('/:id', async (req, res) => {
    const requestId = res.locals.requestId as string
    const sessionId = req.params.id
    if (!z.string().uuid().safeParse(sessionId).success) {
      res.status(404).json(errorBody('NOT_FOUND', 'Unknown session.', requestId))
      return
    }

    try {
      const session = await requireSession(pool, config, req, res)
      if (!session) {
        return
      }
      const owned = await loadOwnedSession(pool, sessionId, session.id, session.role === 'administrator')
      if (!owned) {
        res.status(404).json(errorBody('NOT_FOUND', 'Unknown session.', requestId))
        return
      }
      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({ data: owned })
    } catch {
      res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
    }
  })

  return router
}
