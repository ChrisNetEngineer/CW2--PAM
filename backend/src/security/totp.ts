import { createCipheriv, createDecipheriv, createHmac, randomBytes, timingSafeEqual } from 'node:crypto'

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
const RECOVERY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
const STEP_SECONDS = 30
const DIGITS = 6

export type EncryptedTotpSecret = {
  keyId: string
  nonce: Buffer
  ciphertext: Buffer
  authTag: Buffer
}

export function createTotpSecret(): Buffer {
  return randomBytes(20)
}

export function encodeBase32(bytes: Buffer): string {
  let bits = 0
  let value = 0
  let output = ''

  for (const byte of bytes) {
    value = (value << 8) | byte
    bits += 8
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
  }

  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31]
  }

  return output
}

export function decodeBase32(input: string): Buffer {
  const cleaned = input.toUpperCase().replace(/[\s=-]/g, '')
  let bits = 0
  let value = 0
  const output: number[] = []

  for (const character of cleaned) {
    const index = BASE32_ALPHABET.indexOf(character)
    if (index < 0) {
      throw new Error('Invalid authenticator secret.')
    }
    value = (value << 5) | index
    bits += 5
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 255)
      bits -= 8
    }
  }

  return Buffer.from(output)
}

export function otpauthUri(username: string, secret: Buffer): string {
  const label = encodeURIComponent(`PAM:${username}`)
  const issuer = encodeURIComponent('PAM')
  return `otpauth://totp/${label}?secret=${encodeBase32(secret)}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30`
}

export function currentTotpStep(now = Date.now()): number {
  return Math.floor(now / 1000 / STEP_SECONDS)
}

function hotp(secret: Buffer, step: number): string {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(step))
  const digest = createHmac('sha1', secret).update(counter).digest()
  const offset = digest[digest.length - 1]! & 0x0f
  const binary =
    ((digest[offset]! & 0x7f) << 24) |
    ((digest[offset + 1]! & 0xff) << 16) |
    ((digest[offset + 2]! & 0xff) << 8) |
    (digest[offset + 3]! & 0xff)
  return String(binary % 10 ** DIGITS).padStart(DIGITS, '0')
}

function codesMatch(actual: string, expected: string): boolean {
  const left = Buffer.from(actual)
  const right = Buffer.from(expected)
  return left.length === right.length && timingSafeEqual(left, right)
}

export function matchTotpCode(
  secret: Buffer,
  code: string,
  lastAcceptedStep: number | null,
  now = Date.now(),
): number | null {
  if (!/^\d{6}$/.test(code)) {
    return null
  }

  const current = currentTotpStep(now)
  for (const step of [current - 1, current, current + 1]) {
    if (lastAcceptedStep !== null && step <= lastAcceptedStep) {
      continue
    }
    if (codesMatch(hotp(secret, step), code)) {
      return step
    }
  }

  return null
}

export function totpAad(userId: string, keyId: string): Buffer {
  return Buffer.from(`pam.totp.v1\n${userId}\n${keyId}`, 'utf8')
}

export function encryptTotpSecret(key: Buffer, keyId: string, userId: string, secret: Buffer): EncryptedTotpSecret {
  const nonce = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, nonce)
  cipher.setAAD(totpAad(userId, keyId))
  const ciphertext = Buffer.concat([cipher.update(encodeBase32(secret), 'utf8'), cipher.final()])
  return {
    keyId,
    nonce,
    ciphertext,
    authTag: cipher.getAuthTag(),
  }
}

export function decryptTotpSecret(key: Buffer, userId: string, encrypted: EncryptedTotpSecret): Buffer {
  const decipher = createDecipheriv('aes-256-gcm', key, encrypted.nonce)
  decipher.setAAD(totpAad(userId, encrypted.keyId))
  decipher.setAuthTag(encrypted.authTag)
  const secret = Buffer.concat([decipher.update(encrypted.ciphertext), decipher.final()]).toString('utf8')
  return decodeBase32(secret)
}

export function createRecoveryCodes(count = 8): string[] {
  const codes: string[] = []
  while (codes.length < count) {
    const bytes = randomBytes(8)
    let text = ''
    for (const byte of bytes) {
      text += RECOVERY_ALPHABET[byte % RECOVERY_ALPHABET.length]
    }
    const code = `${text.slice(0, 4)}-${text.slice(4, 8)}`
    if (!codes.includes(code)) {
      codes.push(code)
    }
  }
  return codes
}

export function normalizeRecoveryCode(code: string): string {
  return code.toUpperCase().replace(/[\s-]/g, '')
}
