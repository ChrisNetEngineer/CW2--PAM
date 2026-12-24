import { Router } from 'express'
import type { Pool } from 'pg'
import type { AppConfig } from '../../config/env.js'
import { errorBody } from '../../http/errors.js'
import { loadSession } from '../auth/session.js'
import { loadDashboardSummary } from './summary.js'

export function createDashboardRouter(pool: Pool, config: AppConfig): Router {
  const router = Router()

  router.get('/summary', async (req, res) => {
    const requestId = res.locals.requestId as string

    try {
      const user = await loadSession(pool, config, req.cookies?.pam_session as string | undefined, {
        rotateCsrf: false,
      })

      if (!user) {
        res.status(401).json(errorBody('UNAUTHENTICATED', 'Sign in is required.', requestId))
        return
      }

      const timeZone = typeof req.query.timeZone === 'string' ? req.query.timeZone : undefined
      const summary = await loadDashboardSummary(pool, user, timeZone)
      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({ data: summary })
    } catch {
      res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
    }
  })

  return router
}
