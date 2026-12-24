import { createHash } from 'node:crypto'
import { Client, type ConnectConfig } from 'ssh2'

export type SshVerifyOutcome =
  | 'VERIFIED'
  | 'AUTH_REJECTED'
  | 'UNREACHABLE'
  | 'HOST_IDENTITY_ERROR'
  | 'TIMEOUT'
  | 'UNKNOWN'

export type SshVerifyResult = {
  outcome: SshVerifyOutcome
  hostIdentity: string | null
}

type SshVerifyInput = {
  address: string
  port: number
  username: string
  password: string
  expectedHostIdentity: string | null
}

export function sshSha256Fingerprint(hostKey: Buffer): string {
  return `SHA256:${createHash('sha256').update(hostKey).digest('base64').replace(/=+$/g, '')}`
}

function classifySshError(error: Error & { level?: string }, hostRejected: boolean): SshVerifyOutcome {
  if (hostRejected) {
    return 'HOST_IDENTITY_ERROR'
  }
  if (error.level === 'client-authentication') {
    return 'AUTH_REJECTED'
  }
  if (error.message.includes('Timed out')) {
    return 'TIMEOUT'
  }
  if (error.level === 'client-socket' || error.level === 'client-timeout') {
    return error.level === 'client-timeout' ? 'TIMEOUT' : 'UNREACHABLE'
  }
  return 'UNKNOWN'
}

export function verifyDebianSshPassword(input: SshVerifyInput): Promise<SshVerifyResult> {
  return new Promise((resolve) => {
    const client = new Client()
    let settled = false
    let hostRejected = false
    let observedIdentity: string | null = null

    const finish = (result: SshVerifyResult) => {
      if (settled) {
        return
      }
      settled = true
      client.end()
      resolve(result)
    }

    client
      .on('ready', () => {
        finish({ outcome: 'VERIFIED', hostIdentity: observedIdentity })
      })
      .on('error', (error: Error & { level?: string }) => {
        finish({
          outcome: classifySshError(error, hostRejected),
          hostIdentity: observedIdentity,
        })
      })
      .on('timeout', () => {
        finish({ outcome: 'TIMEOUT', hostIdentity: observedIdentity })
      })

    const config: ConnectConfig = {
      host: input.address,
      port: input.port,
      username: input.username,
      password: input.password,
      readyTimeout: 10000,
      hostVerifier: (key: Buffer) => {
        observedIdentity = sshSha256Fingerprint(key)
        if (input.expectedHostIdentity && input.expectedHostIdentity !== observedIdentity) {
          hostRejected = true
          return false
        }
        return true
      },
    }

    try {
      client.connect(config)
    } catch {
      finish({ outcome: 'UNKNOWN', hostIdentity: observedIdentity })
    }
  })
}
