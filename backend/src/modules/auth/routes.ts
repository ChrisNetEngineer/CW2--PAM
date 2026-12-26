import { Router, type Request, type Response } from 'express'
import type { Pool } from 'pg'
import { z } from 'zod'
import type { AppConfig } from '../../config/env.js'
import { errorBody } from '../../http/errors.js'
import { consumeRateLimit } from '../../security/rateLimit.js'
import { tokenDigestMatches } from '../../security/tokens.js'
import { checkPassword, type LoginSuccess } from './login.js'
import { revokeSession } from './logout.js'
import { beginMfaChallenge, confirmMfaEnrollment, verifyMfaCode, verifyMfaRecovery } from './mfa.js'
import { loadSession } from './session.js'

const loginSchema = z
  .object({
    username: z.string().trim().min(1).max(64),
    password: z.string().min(1).max(256),
  })
  .strict()

const mfaCodeSchema = z
  .object({
    challenge: z.string().trim().min(1).max(128),
    code: z.string().trim().regex(/^\d{6}$/),
  })
  .strict()

const mfaRecoverySchema = z
  .object({
    challenge: z.string().trim().min(1).max(128),
    recoveryCode: z.string().trim().min(8).max(32),
  })
  .strict()

function setSessionCookie(res: Response, config: AppConfig, token: string) {
  res.cookie('pam_session', token, {
    httpOnly: true,
    secure: config.cookieSecure,
    sameSite: 'strict',
    path: '/',
    maxAge: config.sessionAbsoluteMs,
  })
}

function sessionBody(result: LoginSuccess, recoveryCodes?: string[]) {
  return {
    data: {
      user: result.user,
      csrfToken: result.csrfToken,
      expiresAt: result.expiresAt.toISOString(),
      ...(recoveryCodes ? { recoveryCodes } : {}),
    },
  }
}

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
      const user = await checkPassword(pool, {
        username: parsed.data.username,
        password: parsed.data.password,
        requestId,
        sourceIp,
      })

      if (!user) {
        res.status(401).json(
          errorBody('UNAUTHENTICATED', 'Unable to sign in. Check your details and try again.', requestId),
        )
        return
      }

      const challenge = await beginMfaChallenge(pool, config, user)
      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({ data: challenge })
    } catch {
      res.status(503).json(errorBody('UNAVAILABLE', 'Sign-in is currently unavailable. Try again later.', requestId))
    }
  })

  async function completeMfa(
    req: Request,
    res: Response,
    run: (input: { requestId: string; sourceIp: string | null }) => Promise<
      | { ok: true; session: LoginSuccess; recoveryCodes?: string[] }
      | { ok: false; status: 401 | 429; message: string }
    >,
  ) {
    const requestId = res.locals.requestId as string
    const origin = req.get('origin')

    if (origin !== config.frontendOrigin) {
      res.status(403).json(errorBody('FORBIDDEN', 'Access denied', requestId))
      return
    }

    try {
      const result = await run({ requestId, sourceIp: req.ip ?? null })
      if (!result.ok) {
        const code = result.status === 429 ? 'RATE_LIMITED' : 'UNAUTHENTICATED'
        res.status(result.status).json(errorBody(code, result.message, requestId))
        return
      }

      setSessionCookie(res, config, result.session.sessionToken)
      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json(sessionBody(result.session, result.recoveryCodes))
    } catch {
      res.status(503).json(errorBody('UNAVAILABLE', 'Sign-in is currently unavailable. Try again later.', requestId))
    }
  }

  router.post('/mfa/confirm', async (req, res) => {
    const requestId = res.locals.requestId as string
    const parsed = mfaCodeSchema.safeParse(req.body)
    if (!parsed.success) {
      if (req.get('origin') !== config.frontendOrigin) {
        res.status(403).json(errorBody('FORBIDDEN', 'Access denied', requestId))
        return
      }
      res.status(400).json(errorBody('INVALID_REQUEST', 'Unable to sign in. Check your details and try again.', requestId))
      return
    }

    await completeMfa(req, res, ({ requestId: id, sourceIp }) =>
      confirmMfaEnrollment(pool, config, {
        challenge: parsed.data.challenge,
        code: parsed.data.code,
        requestId: id,
        sourceIp,
      }),
    )
  })

  router.post('/mfa/verify', async (req, res) => {
    const requestId = res.locals.requestId as string
    const parsed = mfaCodeSchema.safeParse(req.body)
    if (!parsed.success) {
      if (req.get('origin') !== config.frontendOrigin) {
        res.status(403).json(errorBody('FORBIDDEN', 'Access denied', requestId))
        return
      }
      res.status(400).json(errorBody('INVALID_REQUEST', 'Unable to sign in. Check your details and try again.', requestId))
      return
    }

    await completeMfa(req, res, ({ requestId: id, sourceIp }) =>
      verifyMfaCode(pool, config, {
        challenge: parsed.data.challenge,
        code: parsed.data.code,
        requestId: id,
        sourceIp,
      }),
    )
  })

  router.post('/mfa/recover', async (req, res) => {
    const requestId = res.locals.requestId as string
    const parsed = mfaRecoverySchema.safeParse(req.body)
    if (!parsed.success) {
      if (req.get('origin') !== config.frontendOrigin) {
        res.status(403).json(errorBody('FORBIDDEN', 'Access denied', requestId))
        return
      }
      res.status(400).json(errorBody('INVALID_REQUEST', 'Unable to sign in. Check your details and try again.', requestId))
      return
    }

    await completeMfa(req, res, ({ requestId: id, sourceIp }) =>
      verifyMfaRecovery(pool, config, {
        challenge: parsed.data.challenge,
        recoveryCode: parsed.data.recoveryCode,
        requestId: id,
        sourceIp,
      }),
    )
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
