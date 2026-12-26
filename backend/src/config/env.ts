import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

export type AppConfig = {
  nodeEnv: string
  port: number
  listenHost: string
  frontendOrigin: string
  cookieSecure: boolean
  sessionIdleMs: number
  sessionAbsoluteMs: number
  targetAllowlist: string[]
  targetAllowedPorts: number[]
  vault: {
    keyId: string
    key: Buffer
  }
  database: {
    host: string
    port: number
    database: string
    user: string
    password: string
  }
}

function required(name: string, value: string | undefined): string {
  if (!value || value.trim() === '') {
    throw new Error(`Missing required configuration: ${name}`)
  }
  return value.trim()
}

function readPasswordFile(pathValue: string): string {
  const absolutePath = resolve(process.cwd(), pathValue)
  return readFileSync(absolutePath, 'utf8').replace(/^\uFEFF/, '').trim()
}

function readVaultKey(pathValue: string): Buffer {
  const absolutePath = resolve(process.cwd(), pathValue)
  const raw = readFileSync(absolutePath)
  const text = raw.toString('utf8').replace(/^\uFEFF/, '').trim()
  if (/^[A-Za-z0-9+/]+=*$/.test(text)) {
    const decoded = Buffer.from(text, 'base64')
    if (decoded.length === 32) {
      return decoded
    }
  }
  if (raw.length === 32) {
    return raw
  }
  throw new Error('Vault key must be 32 bytes.')
}

export function loadConfig(): AppConfig {
  const passwordFile = required('PG_PASSWORD_FILE', process.env.PG_PASSWORD_FILE)
  const vaultKeyFile = required('VAULT_KEY_FILE', process.env.VAULT_KEY_FILE)
  const vaultKeyId = required('VAULT_KEY_ID', process.env.VAULT_KEY_ID)
  const port = Number(process.env.PORT ?? '8080')
  const pgPort = Number(process.env.PGPORT ?? '5432')
  const idleMinutes = Number(process.env.SESSION_IDLE_MINUTES ?? '30')
  const absoluteHours = Number(process.env.SESSION_ABSOLUTE_HOURS ?? '8')

  if (!Number.isInteger(port) || port <= 0) {
    throw new Error('PORT must be a positive integer.')
  }

  const targetAllowlist = (process.env.TARGET_ALLOWLIST ?? '192.168.20.0/24,127.0.0.1')
    .split(',')
    .map((entry) => entry.trim())
    .filter(Boolean)
  const targetAllowedPorts = (process.env.TARGET_ALLOWED_PORTS ?? '22,3389')
    .split(',')
    .map((entry) => Number(entry.trim()))
    .filter((entry) => Number.isInteger(entry) && entry >= 1 && entry <= 65535)

  if (targetAllowlist.length === 0 || targetAllowedPorts.length === 0) {
    throw new Error('Target allowlist and allowed ports must not be empty.')
  }

  return {
    nodeEnv: process.env.NODE_ENV ?? 'development',
    port,
    listenHost: process.env.LISTEN_HOST?.trim() || '127.0.0.1',
    frontendOrigin: required('FRONTEND_ORIGIN', process.env.FRONTEND_ORIGIN),
    cookieSecure: (process.env.COOKIE_SECURE ?? 'false') === 'true',
    sessionIdleMs: idleMinutes * 60 * 1000,
    sessionAbsoluteMs: absoluteHours * 60 * 60 * 1000,
    targetAllowlist,
    targetAllowedPorts,
    vault: {
      keyId: vaultKeyId,
      key: readVaultKey(vaultKeyFile),
    },
    database: {
      host: required('PGHOST', process.env.PGHOST),
      port: pgPort,
      database: required('PGDATABASE', process.env.PGDATABASE),
      user: required('PGUSER', process.env.PGUSER),
      password: readPasswordFile(passwordFile),
    },
  }
}
