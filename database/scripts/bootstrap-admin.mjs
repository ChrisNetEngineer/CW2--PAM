import { randomBytes } from 'node:crypto'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'
import argon2 from 'argon2'

const scriptDir = dirname(fileURLToPath(import.meta.url))
const secretsDir = resolve(scriptDir, '../secrets')
const passwordFile = resolve(secretsDir, 'admin_password.txt')

const ADMIN_USERNAME = 'admin'
const ADMIN_DISPLAY_NAME = 'Administrator'

function readSecret(path) {
  return readFileSync(path, 'utf8').replace(/^\uFEFF/, '').trim()
}

function ensureAdminPassword() {
  if (existsSync(passwordFile)) {
    const existing = readSecret(passwordFile)
    if (existing.length < 5) {
      throw new Error('database/secrets/admin_password.txt must contain at least 15 characters.')
    }
    return existing
  }

  const generated = randomBytes(24).toString('base64url')
  writeFileSync(passwordFile, `${generated}\n`, { encoding: 'utf8', mode: 0o600 })
  return generated
}

function sqlLiteral(value) {
  return `'${value.replaceAll("'", "''")}'`
}

function runPsql(sql) {
  const result = spawnSync(
    'docker',
    ['exec', '-i', 'pam-postgres', 'psql', '-U', 'pam', '-d', 'pam', '-v', 'ON_ERROR_STOP=1', '-tA'],
    {
      input: sql,
      encoding: 'utf8',
    },
  )

  if (result.status !== 0) {
    throw new Error(result.stderr || result.stdout || 'psql command failed')
  }

  return result.stdout.trim()
}

const password = ensureAdminPassword()
const passwordHash = await argon2.hash(password, {
  type: argon2.argon2id,
  memoryCost: 19456,
  timeCost: 2,
  parallelism: 1,
})

if (!passwordHash.startsWith('$argon2id$')) {
  throw new Error('Generated hash is not Argon2id.')
}

const existing = runPsql(
  `SELECT id FROM users WHERE username_normalized = ${sqlLiteral(ADMIN_USERNAME)};`,
)

if (existing) {
  console.log('Admin account already exists; password hash was not changed.')
  process.exit(0)
}

runPsql(`
INSERT INTO users (
  username_normalized,
  display_name,
  password_hash,
  role,
  enabled,
  must_change_password
) VALUES (
  ${sqlLiteral(ADMIN_USERNAME)},
  ${sqlLiteral(ADMIN_DISPLAY_NAME)},
  ${sqlLiteral(passwordHash)},
  'administrator',
  TRUE,
  TRUE
);
`)

console.log('Admin account created with an Argon2id password hash.')
console.log('Username: admin')
console.log('Password file: database/secrets/admin_password.txt')
console.log('The password itself was not written to the database.')
