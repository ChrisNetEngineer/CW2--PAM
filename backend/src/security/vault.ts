import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'

export type EncryptedCredential = {
  keyId: string
  nonce: Buffer
  ciphertext: Buffer
  authTag: Buffer
}

export function credentialAad(accountId: string, version: number, keyId: string): Buffer {
  return Buffer.from(`pam.credential.v1\n${accountId}\n${version}\n${keyId}`, 'utf8')
}

export function encryptCredential(
  key: Buffer,
  keyId: string,
  accountId: string,
  version: number,
  password: string,
): EncryptedCredential {
  const nonce = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, nonce)
  cipher.setAAD(credentialAad(accountId, version, keyId))
  const ciphertext = Buffer.concat([cipher.update(password, 'utf8'), cipher.final()])
  return {
    keyId,
    nonce,
    ciphertext,
    authTag: cipher.getAuthTag(),
  }
}

export function decryptCredential(
  key: Buffer,
  accountId: string,
  version: number,
  encrypted: EncryptedCredential,
): string {
  const decipher = createDecipheriv('aes-256-gcm', key, encrypted.nonce)
  decipher.setAAD(credentialAad(accountId, version, encrypted.keyId))
  decipher.setAuthTag(encrypted.authTag)
  return Buffer.concat([decipher.update(encrypted.ciphertext), decipher.final()]).toString('utf8')
}
