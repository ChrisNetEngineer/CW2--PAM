import type { Pool, PoolClient } from 'pg'

export type PasswordPolicy = {
  rotationIntervalDays: number
  scheduledRotation: boolean
  rotateOnConnect: boolean
  rotateAfterSession: boolean
  minLength: number
  requireUpper: boolean
  requireLower: boolean
  requireDigit: boolean
  requireSymbol: boolean
  symbols: string
  excludeAmbiguous: boolean
}

type PolicyRow = {
  rotation_interval_seconds: number | null
  rotation_enabled: boolean
  rotate_on_connect: boolean
  rotate_after_use: boolean
  password_policy: unknown
}

export const defaultPasswordPolicy: PasswordPolicy = {
  rotationIntervalDays: 30,
  scheduledRotation: true,
  rotateOnConnect: true,
  rotateAfterSession: true,
  minLength: 24,
  requireUpper: true,
  requireLower: true,
  requireDigit: true,
  requireSymbol: true,
  symbols: '-_',
  excludeAmbiguous: true,
}

const allowedSymbols = '-_!@#$%^&*'

function asBoolean(value: unknown, fallback: boolean): boolean {
  return typeof value === 'boolean' ? value : fallback
}

function asSymbols(value: unknown, fallback: string): string {
  if (typeof value !== 'string') {
    return fallback
  }
  const unique = [...new Set(value.split(''))].filter((char) => allowedSymbols.includes(char))
  return unique.join('')
}

export function normalizePasswordPolicy(input: Partial<PasswordPolicy> | null | undefined): PasswordPolicy {
  const minLength = Number.isInteger(input?.minLength) ? Number(input?.minLength) : defaultPasswordPolicy.minLength
  const rotationIntervalDays = Number.isInteger(input?.rotationIntervalDays)
    ? Number(input?.rotationIntervalDays)
    : defaultPasswordPolicy.rotationIntervalDays
  return {
    rotationIntervalDays,
    scheduledRotation: true,
    rotateOnConnect: true,
    rotateAfterSession: true,
    minLength,
    requireUpper: input?.requireUpper ?? defaultPasswordPolicy.requireUpper,
    requireLower: input?.requireLower ?? defaultPasswordPolicy.requireLower,
    requireDigit: input?.requireDigit ?? defaultPasswordPolicy.requireDigit,
    requireSymbol: input?.requireSymbol ?? defaultPasswordPolicy.requireSymbol,
    symbols: asSymbols(input?.symbols, defaultPasswordPolicy.symbols),
    excludeAmbiguous: input?.excludeAmbiguous ?? defaultPasswordPolicy.excludeAmbiguous,
  }
}

export function passwordPolicyError(policy: PasswordPolicy): string | null {
  if (!Number.isInteger(policy.rotationIntervalDays) || policy.rotationIntervalDays < 1 || policy.rotationIntervalDays > 365) {
    return 'Rotation frequency must be between 1 and 365 days.'
  }
  if (!Number.isInteger(policy.minLength) || policy.minLength < 12 || policy.minLength > 64) {
    return 'Password length must be between 12 and 64 characters.'
  }
  if (!policy.requireUpper && !policy.requireLower && !policy.requireDigit && !policy.requireSymbol) {
    return 'Choose at least one character type.'
  }
  if (policy.requireSymbol && policy.symbols.length === 0) {
    return 'Enter at least one allowed symbol.'
  }
  if ([...policy.symbols].some((char) => !allowedSymbols.includes(char))) {
    return 'Symbols may only include -_!@#$%^&*.'
  }
  const requiredCount =
    Number(policy.requireUpper) + Number(policy.requireLower) + Number(policy.requireDigit) + Number(policy.requireSymbol)
  if (policy.minLength < requiredCount) {
    return 'Password length is too short for the selected character types.'
  }
  return null
}

function policyFromRow(row: PolicyRow | undefined): PasswordPolicy {
  const stored = row?.password_policy && typeof row.password_policy === 'object' ? (row.password_policy as Record<string, unknown>) : {}
  const seconds = row?.rotation_interval_seconds ?? defaultPasswordPolicy.rotationIntervalDays * 86400
  return normalizePasswordPolicy({
    rotationIntervalDays: Math.max(1, Math.round(seconds / 86400)),
    scheduledRotation: true,
    rotateOnConnect: true,
    rotateAfterSession: true,
    minLength: typeof stored.minLength === 'number' ? stored.minLength : defaultPasswordPolicy.minLength,
    requireUpper: asBoolean(stored.requireUpper, defaultPasswordPolicy.requireUpper),
    requireLower: asBoolean(stored.requireLower, defaultPasswordPolicy.requireLower),
    requireDigit: asBoolean(stored.requireDigit, defaultPasswordPolicy.requireDigit),
    requireSymbol: asBoolean(stored.requireSymbol, defaultPasswordPolicy.requireSymbol),
    symbols: asSymbols(stored.symbols, defaultPasswordPolicy.symbols),
    excludeAmbiguous: asBoolean(stored.excludeAmbiguous, defaultPasswordPolicy.excludeAmbiguous),
  })
}

export async function loadPasswordPolicy(db: Pool | PoolClient): Promise<PasswordPolicy> {
  const result = await db.query<PolicyRow>(
    `SELECT rotation_interval_seconds, rotation_enabled, rotate_on_connect, rotate_after_use, password_policy
       FROM platforms
      WHERE adapter_key = 'debian_ssh'
      LIMIT 1`,
  )
  return policyFromRow(result.rows[0])
}

export async function savePasswordPolicy(client: PoolClient, policy: PasswordPolicy): Promise<void> {
  const stored = {
    minLength: policy.minLength,
    requireUpper: policy.requireUpper,
    requireLower: policy.requireLower,
    requireDigit: policy.requireDigit,
    requireSymbol: policy.requireSymbol,
    symbols: policy.symbols,
    excludeAmbiguous: policy.excludeAmbiguous,
  }
  await client.query(
    `UPDATE platforms
        SET rotation_interval_seconds = $1,
            rotation_enabled = $2,
            rotate_on_connect = $3,
            rotate_after_use = $4,
            password_policy = $5::jsonb
      WHERE adapter_key IN ('debian_ssh', 'debian_xrdp')`,
    [
      policy.rotationIntervalDays * 86400,
      true,
      true,
      true,
      JSON.stringify(stored),
    ],
  )
  await client.query(
    `UPDATE accounts
        SET next_rotation_at = COALESCE(last_rotated_at, created_at) + make_interval(days => $1),
            updated_at = NOW()
      WHERE purpose = 'managed'
        AND status <> 'archived'`,
    [policy.rotationIntervalDays],
  )
}
