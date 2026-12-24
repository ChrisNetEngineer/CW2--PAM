import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'

export function createOpaqueToken(): string {
  return randomBytes(32).toString('base64url')
}

export function digestToken(token: string): string {
  return createHash('sha256').update(token).digest('hex')
}

export function tokenDigestMatches(token: string, digest: string): boolean {
  const actual = Buffer.from(digestToken(token), 'hex')
  const expected = Buffer.from(digest, 'hex')
  return actual.length === expected.length && timingSafeEqual(actual, expected)
}
