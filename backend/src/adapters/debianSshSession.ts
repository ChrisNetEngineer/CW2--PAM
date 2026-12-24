import { StringDecoder } from 'node:string_decoder'
import { Client, type ClientChannel } from 'ssh2'
import { sshSha256Fingerprint } from './debianSsh.js'

export type SshShellFailure = 'AUTH_REJECTED' | 'UNREACHABLE' | 'HOST_IDENTITY_ERROR' | 'TIMEOUT' | 'UNKNOWN'

export class SshShellError extends Error {
  readonly code: SshShellFailure

  constructor(code: SshShellFailure, message: string) {
    super(message)
    this.code = code
  }
}

export type SshShell = {
  write(data: string): void
  resize(cols: number, rows: number): void
  close(): void
}

type OpenShellInput = {
  address: string
  port: number
  username: string
  password: string
  expectedHostIdentity: string
  cols: number
  rows: number
  onData: (text: string) => void
  onClose: () => void
}

export function openDebianSshShell(input: OpenShellInput): Promise<SshShell> {
  return new Promise((resolve, reject) => {
    const client = new Client()
    let settled = false
    let hostRejected = false
    let shell: ClientChannel | null = null
    const decoder = new StringDecoder('utf8')

    const fail = (code: SshShellFailure, message: string) => {
      if (settled) {
        return
      }
      settled = true
      client.end()
      reject(new SshShellError(code, message))
    }

    client
      .on('ready', () => {
        client.shell(
          {
            term: 'xterm-256color',
            cols: input.cols,
            rows: input.rows,
          },
          (error, stream) => {
            if (error || !stream) {
              fail('UNKNOWN', 'The target did not open a terminal.')
              return
            }
            shell = stream
            stream.on('data', (chunk: Buffer) => {
              input.onData(decoder.write(chunk))
            })
            stream.stderr.on('data', (chunk: Buffer) => {
              input.onData(decoder.write(chunk))
            })
            stream.on('close', () => {
              client.end()
              input.onClose()
            })
            if (settled) {
              stream.close()
              return
            }
            settled = true
            resolve({
              write(data: string) {
                stream.write(data)
              },
              resize(cols: number, rows: number) {
                stream.setWindow(rows, cols, 0, 0)
              },
              close() {
                stream.close()
                client.end()
              },
            })
          },
        )
      })
      .on('error', (error: Error & { level?: string }) => {
        if (hostRejected) {
          fail('HOST_IDENTITY_ERROR', 'The target host identity does not match the recorded fingerprint.')
          return
        }
        if (error.level === 'client-authentication') {
          fail('AUTH_REJECTED', 'The target rejected the stored password.')
          return
        }
        if (error.message.includes('Timed out') || error.level === 'client-timeout') {
          fail('TIMEOUT', 'The target did not respond in time.')
          return
        }
        if (error.level === 'client-socket') {
          fail('UNREACHABLE', 'The target could not be reached.')
          return
        }
        fail('UNKNOWN', 'The SSH session could not be opened.')
      })
      .on('timeout', () => {
        fail('TIMEOUT', 'The target did not respond in time.')
      })

    try {
      client.connect({
        host: input.address,
        port: input.port,
        username: input.username,
        password: input.password,
        readyTimeout: 10000,
        hostVerifier: (key: Buffer) => {
          const observed = sshSha256Fingerprint(key)
          if (observed !== input.expectedHostIdentity) {
            hostRejected = true
            return false
          }
          return true
        },
      })
    } catch {
      fail('UNKNOWN', 'The SSH session could not be opened.')
    }
  })
}
