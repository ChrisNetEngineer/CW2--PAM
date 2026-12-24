import type { Request, Response } from 'express'
import type { Pool } from 'pg'
import type { AppConfig } from '../../config/env.js'
import { errorBody } from '../../http/errors.js'
import { tokenDigestMatches } from '../../security/tokens.js'
import { loadSession, type LoadedSession } from './session.js'

export async function requireSession(
  pool: Pool,
  config: AppConfig,
  req: Request,
  res: Response,
  options: { rotateCsrf?: boolean; requireCsrf?: boolean } = {},
): Promise<LoadedSession | null> {
  const requestId = res.locals.requestId as string
  const session = await loadSession(pool, config, req.cookies?.pam_session as string | undefined, {
    rotateCsrf: options.rotateCsrf ?? false,
  })

  if (!session) {
    res.status(401).json(errorBody('UNAUTHENTICATED', 'Sign in is required.', requestId))
    return null
  }

  if (options.requireCsrf) {
    const origin = req.get('origin')
    const csrfToken = req.get('x-csrf-token')
    if (origin !== config.frontendOrigin || !csrfToken || !tokenDigestMatches(csrfToken, session.csrfDigest)) {
      res.status(403).json(errorBody('FORBIDDEN', 'Access denied.', requestId))
      return null
    }
  }

  return session
}

export function requireAdministrator(session: LoadedSession, res: Response): boolean {
  if (session.role === 'administrator') {
    return true
  }

  res.status(403).json(errorBody('FORBIDDEN', 'Administrator access is required.', res.locals.requestId as string))
  return false
}
