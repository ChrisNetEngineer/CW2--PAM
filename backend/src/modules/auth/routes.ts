import { Router } from 'express'
import type { Pool } from 'pg'
import { z } from 'zod'
import type { AppConfig } from '../../config/env.js'
import { errorBody } from '../../http/errors.js'
import { consumeRateLimit } from '../../security/rateLimit.js'
import { tokenDigestMatches } from '../../security/tokens.js'
import { loginWithPassword } from './login.js'
import { revokeSession } from './logout.js'
import { loadSession } from './session.js'

const loginSchema = z
  .object({
    username: z.string().trim().min(1).max(64),
    password: z.string().min(1).max(256),
  })
  .strict()

export function createAuthRouter(pool: Pool, config: AppConfig): Router {
  const router = Router()

  router.post('/login', async (req, res) => {
    const requestId = res.locals.requestId as string
    const origin = req.get('origin')

    if (origin !== config.frontendOrigin) {
      res.status(403).json(errorBody('FORBIDDEN', 'Access denied', requestId))
      return
    }

    const sourceIp = req.ip ?? null
    const rateKey = `${sourceIp ?? 'unknown'}:${String(req.body?.username ?? '').toLowerCase()}`
    if (!consumeRateLimit(rateKey, 10, 15 * 60 * 1000)) {
      res.status(429).json(errorBody('RATE_LIMITED', 'Too many sign-in attempts. Try again later.', requestId))
      return
    }

    const parsed = loginSchema.safeParse(req.body)
    if (!parsed.success) {
      res.status(400).json(errorBody('INVALID_REQUEST', 'Unable to sign in. Check your details and try again.', requestId))
      return
    }

    try {
      const result = await loginWithPassword(pool, config, {
        username: parsed.data.username,
        password: parsed.data.password,
        requestId,
        sourceIp,
      })

      if (!result) {
        res.status(401).json(
          errorBody('UNAUTHENTICATED', 'Unable to sign in. Check your details and try again.', requestId),
        )
        return
      }

      res.cookie('pam_session', result.sessionToken, {
        httpOnly: true,
        secure: config.cookieSecure,
        sameSite: 'strict',
        path: '/',
        maxAge: config.sessionAbsoluteMs,
      })

      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({
        data: {
          user: result.user,
          csrfToken: result.csrfToken,
          expiresAt: result.expiresAt.toISOString(),
        },
      })
    } catch {
      res.status(503).json(errorBody('UNAVAILABLE', 'Sign-in is currently unavailable. Try again later.', requestId))
    }
  })

  router.get('/me', async (req, res) => {
    const requestId = res.locals.requestId as string

    try {
      const session = await loadSession(pool, config, req.cookies?.pam_session as string | undefined, {
        rotateCsrf: true,
      })

      if (!session) {
        res.status(401).json(errorBody('UNAUTHENTICATED', 'Sign in is required.', requestId))
        return
      }

      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({
        data: {
          id: session.id,
          username: session.username,
          displayName: session.displayName,
          role: session.role,
          mustChangePassword: session.mustChangePassword,
          expiresAt: session.expiresAt,
          csrfToken: session.csrfToken,
        },
      })
    } catch {
      res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
    }
  })

  router.post('/logout', async (req, res) => {
    const requestId = res.locals.requestId as string
    const origin = req.get('origin')
    const sessionToken = req.cookies?.pam_session as string | undefined

    const clearSessionCookie = () => {
      res.clearCookie('pam_session', {
        httpOnly: true,
        secure: config.cookieSecure,
        sameSite: 'strict',
        path: '/',
      })
    }

    if (origin !== config.frontendOrigin) {
      res.status(403).json(errorBody('FORBIDDEN', 'Access denied', requestId))
      return
    }

    try {
      const session = await loadSession(pool, config, sessionToken, { rotateCsrf: false })
      if (!session || !sessionToken) {
        clearSessionCookie()
        res.status(401).json(errorBody('UNAUTHENTICATED', 'Sign in is required.', requestId))
        return
      }

      const csrfToken = req.get('x-csrf-token')
      if (!csrfToken || !tokenDigestMatches(csrfToken, session.csrfDigest)) {
        res.status(403).json(errorBody('FORBIDDEN', 'Access denied', requestId))
        return
      }

      await revokeSession(pool, {
        sessionToken,
        userId: session.id,
        requestId,
        sourceIp: req.ip ?? null,
      })

      clearSessionCookie()
      res.setHeader('Cache-Control', 'no-store')
      res.status(204).send()
    } catch {
      res.status(503).json(errorBody('UNAVAILABLE', 'Sign-out is currently unavailable. Try again later.', requestId))
    }
  })

  return router
}
