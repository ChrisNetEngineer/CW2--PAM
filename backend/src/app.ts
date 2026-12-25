import { randomUUID } from 'node:crypto'
import cookieParser from 'cookie-parser'
import cors from 'cors'
import express from 'express'
import type { Pool } from 'pg'
import type { AppConfig } from './config/env.js'
import { assertDatabaseReady } from './db/pool.js'
import { errorBody } from './http/errors.js'
import { createAccountRouter } from './modules/accounts/routes.js'
import { createAuditRouter } from './modules/audit/routes.js'
import { createAuthRouter } from './modules/auth/routes.js'
import { createDashboardRouter } from './modules/dashboard/routes.js'
import { createRoleRouter } from './modules/roles/routes.js'
import { createSafeRouter } from './modules/safes/routes.js'
import { createSessionRouter } from './modules/sessions/routes.js'
import { createPasswordPolicyRouter } from './modules/policy/routes.js'
import { createPlatformRouter, createTargetRouter } from './modules/targets/routes.js'
import { createUserRouter } from './modules/users/routes.js'

export function createApp(pool: Pool, config: AppConfig) {
  const app = express()

  app.disable('x-powered-by')
  app.set('trust proxy', false)

  app.use((req, res, next) => {
    const requestId = randomUUID()
    res.locals.requestId = requestId
    res.setHeader('X-Request-Id', requestId)
    next()
  })

  app.use(
    cors({
      origin: config.frontendOrigin,
      credentials: true,
      methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
      allowedHeaders: ['Content-Type', 'Accept', 'X-CSRF-Token'],
    }),
  )
  app.use(express.json({ limit: '16kb' }))
  app.use(cookieParser())

  app.get('/health/live', (_req, res) => {
    res.status(200).json({ data: { status: 'live' } })
  })

  app.get('/health/ready', async (_req, res) => {
    try {
      await assertDatabaseReady(pool)
      res.status(200).json({ data: { status: 'ready' } })
    } catch {
      res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', res.locals.requestId as string))
    }
  })

  app.use('/api/v1/auth', createAuthRouter(pool, config))
  app.use('/api/v1/dashboard', createDashboardRouter(pool, config))
  app.use('/api/v1/users', createUserRouter(pool, config))
  app.use('/api/v1/roles', createRoleRouter(pool, config))
  app.use('/api/v1/safes', createSafeRouter(pool, config))
  app.use('/api/v1/platforms', createPlatformRouter(pool, config))
  app.use('/api/v1/targets', createTargetRouter(pool, config))
  app.use('/api/v1/password-policy', createPasswordPolicyRouter(pool, config))
  app.use('/api/v1/accounts', createAccountRouter(pool, config))
  app.use('/api/v1/sessions', createSessionRouter(pool, config))
  app.use('/api/v1/audit', createAuditRouter(pool, config))

  app.use((req, res) => {
    res.status(404).json(errorBody('NOT_FOUND', 'Not found', res.locals.requestId as string))
  })

  return app
}
