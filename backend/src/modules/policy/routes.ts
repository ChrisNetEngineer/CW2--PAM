import { Router } from 'express'
import type { Pool } from 'pg'
import { z } from 'zod'
import type { AppConfig } from '../../config/env.js'
import { errorBody } from '../../http/errors.js'
import {
  loadPasswordPolicy,
  normalizePasswordPolicy,
  passwordPolicyError,
  savePasswordPolicy,
  type PasswordPolicy,
} from '../../security/passwordPolicy.js'

function publicPolicy(policy: PasswordPolicy) {
  return {
    rotationIntervalDays: policy.rotationIntervalDays,
    minLength: policy.minLength,
    requireUpper: policy.requireUpper,
    requireLower: policy.requireLower,
    requireDigit: policy.requireDigit,
    requireSymbol: policy.requireSymbol,
    symbols: policy.symbols,
    excludeAmbiguous: policy.excludeAmbiguous,
  }
}
import { writeAuditEvent } from '../audit/write.js'
import { requireAdministrator, requireSession } from '../auth/guard.js'

const policySchema = z
  .object({
    rotationIntervalDays: z.number().int(),
    minLength: z.number().int(),
    requireUpper: z.boolean(),
    requireLower: z.boolean(),
    requireDigit: z.boolean(),
    requireSymbol: z.boolean(),
    symbols: z.string().max(16),
    excludeAmbiguous: z.boolean(),
  })
  .strict()

export function createPasswordPolicyRouter(pool: Pool, config: AppConfig): Router {
  const router = Router()

  router.get('/', async (req, res) => {
    const requestId = res.locals.requestId as string

    try {
      const session = await requireSession(pool, config, req, res)
      if (!session || !requireAdministrator(session, res)) {
        return
      }

      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({ data: publicPolicy(await loadPasswordPolicy(pool)) })
    } catch {
      res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
    }
  })

  router.put('/', async (req, res) => {
    const requestId = res.locals.requestId as string

    try {
      const session = await requireSession(pool, config, req, res, { requireCsrf: true })
      if (!session || !requireAdministrator(session, res)) {
        return
      }

      const parsed = policySchema.safeParse(req.body)
      if (!parsed.success) {
        res.status(400).json(errorBody('INVALID_REQUEST', 'Check the password policy values.', requestId))
        return
      }

      const policy = normalizePasswordPolicy(parsed.data)
      const invalid = passwordPolicyError(policy)
      if (invalid) {
        res.status(400).json(errorBody('INVALID_REQUEST', invalid, requestId))
        return
      }

      const client = await pool.connect()
      try {
        await client.query('BEGIN')
        await savePasswordPolicy(client, policy)
        await writeAuditEvent(client, {
          actorId: session.id,
          actorType: 'user',
          action: 'password_policy.update',
          outcome: 'success',
          requestId,
          sourceIp: req.ip ?? null,
          reasonCode: null,
          metadata: {
            rotationIntervalDays: String(policy.rotationIntervalDays),
            minLength: String(policy.minLength),
          },
        })
        await client.query('COMMIT')
      } catch (error) {
        await client.query('ROLLBACK')
        throw error
      } finally {
        client.release()
      }

      res.setHeader('Cache-Control', 'no-store')
      res.status(200).json({
        data: {
          policy: publicPolicy(policy),
          message: 'The password policy was saved.',
        },
      })
    } catch {
      if (!res.headersSent) {
        res.status(503).json(errorBody('UNAVAILABLE', 'Service unavailable', requestId))
      }
    }
  })

  return router
}
