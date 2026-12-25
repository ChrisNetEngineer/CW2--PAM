import { Client, type ConnectConfig } from 'ssh2'
import { sshSha256Fingerprint, type SshVerifyOutcome } from './debianSsh.js'

export type ReconcileResetResult = {
  outcome: SshVerifyOutcome
  hostIdentity: string | null
}

type ReconcileResetInput = {
  address: string
  reconcileUsername: string
  reconcilePassword: string
  targetUsername: string
  newPassword: string
  expectedHostIdentity: string | null
}

const targetUsernamePattern = /^[a-zA-Z_][a-zA-Z0-9_.-]*$/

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

export function resetDebianPasswordWithReconcile(input: ReconcileResetInput): Promise<ReconcileResetResult> {
  return new Promise((resolve) => {
    if (!targetUsernamePattern.test(input.targetUsername)) {
      resolve({ outcome: 'UNKNOWN', hostIdentity: null })
      return
    }

    const client = new Client()
    let settled = false
    let hostRejected = false
    let observedIdentity: string | null = null
    let output = ''
    let sentNew = false
    let sentRetype = false

    const finish = (result: ReconcileResetResult) => {
      if (settled) {
        return
      }
      settled = true
      client.end()
      resolve(result)
    }

    const timer = setTimeout(() => {
      finish({ outcome: 'TIMEOUT', hostIdentity: observedIdentity })
    }, 20000)

    client
      .on('ready', () => {
        client.exec(`sudo -n /usr/bin/passwd ${input.targetUsername}`, { pty: true }, (error, stream) => {
          if (error || !stream) {
            clearTimeout(timer)
            finish({ outcome: 'UNKNOWN', hostIdentity: observedIdentity })
            return
          }

          stream.on('data', (chunk: Buffer) => {
            output += chunk.toString('utf8')
            const text = output.toLowerCase()
            if (!sentNew && text.includes('new') && text.includes('password')) {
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
            if (
              text.includes('not allowed') ||
              text.includes('may not run') ||
              text.includes('unknown user') ||
              text.includes('does not exist')
            ) {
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
      username: input.reconcileUsername,
      password: input.reconcilePassword,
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
