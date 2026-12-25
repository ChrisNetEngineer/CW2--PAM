import { Client, type ConnectConfig } from 'ssh2'
import { sshSha256Fingerprint, type SshVerifyOutcome } from './debianSsh.js'

export type PasswordChangeResult = {
  outcome: SshVerifyOutcome
  hostIdentity: string | null
}

type PasswordChangeInput = {
  address: string
  username: string
  currentPassword: string
  newPassword: string
  expectedHostIdentity: string | null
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

export function changeDebianPassword(input: PasswordChangeInput): Promise<PasswordChangeResult> {
  return new Promise((resolve) => {
    const client = new Client()
    let settled = false
    let hostRejected = false
    let observedIdentity: string | null = null
    let output = ''
    let sentCurrent = false
    let sentNew = false
    let sentRetype = false

    const finish = (result: PasswordChangeResult) => {
      if (settled) {
        return
      }
      settled = true
      client.end()
      resolve(result)
    }

    const timer = setTimeout(() => {
      finish({ outcome: 'TIMEOUT', hostIdentity: observedIdentity })
    }, 15000)

    client
      .on('ready', () => {
        client.exec('passwd', { pty: true }, (error, stream) => {
          if (error || !stream) {
            clearTimeout(timer)
            finish({ outcome: 'UNKNOWN', hostIdentity: observedIdentity })
            return
          }

          stream.on('data', (chunk: Buffer) => {
            output += chunk.toString('utf8')
            const text = output.toLowerCase()
            if (!sentCurrent && text.includes('current') && text.includes('password')) {
              stream.write(`${input.currentPassword}\n`)
              sentCurrent = true
              return
            }
            if (sentCurrent && !sentNew && text.includes('new') && text.includes('password')) {
              stream.write(`${input.newPassword}\n`)
              sentNew = true
              return
            }
            if (sentNew && !sentRetype && (text.includes('retype') || text.includes('repeat') || text.includes('again'))) {
              stream.write(`${input.newPassword}\n`)
              sentRetype = true
            }
          })

          stream.on('close', (code: number | null) => {
            clearTimeout(timer)
            const text = output.toLowerCase()
            if (code === 0 || text.includes('password updated successfully') || text.includes('password changed')) {
              finish({ outcome: 'VERIFIED', hostIdentity: observedIdentity })
              return
            }
            if (text.includes('authentication token manipulation error') || text.includes('incorrect password')) {
              finish({ outcome: 'AUTH_REJECTED', hostIdentity: observedIdentity })
              return
            }
            finish({ outcome: 'UNKNOWN', hostIdentity: observedIdentity })
          })
        })
      })
      .on('error', (error: Error & { level?: string }) => {
        clearTimeout(timer)
        finish({
          outcome: classifySshError(error, hostRejected),
          hostIdentity: observedIdentity,
        })
      })

    const config: ConnectConfig = {
      host: input.address,
      port: 22,
      username: input.username,
      password: input.currentPassword,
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
      clearTimeout(timer)
      finish({ outcome: 'UNKNOWN', hostIdentity: observedIdentity })
    }
  })
}
