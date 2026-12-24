import { createHash } from 'node:crypto'
import net from 'node:net'
import tls from 'node:tls'
import { RdpClient, type RdpTransport } from 'ai-remote/protocols/rdp'

export type VerifyOutcome =
  | 'VERIFIED'
  | 'AUTH_REJECTED'
  | 'UNREACHABLE'
  | 'HOST_IDENTITY_ERROR'
  | 'TIMEOUT'
  | 'UNKNOWN'

export type RdpVerifyResult = {
  outcome: VerifyOutcome
  hostIdentity: string | null
}

type RdpVerifyInput = {
  address: string
  port: number
  username: string
  password: string
  expectedHostIdentity: string | null
}

type CertificateObservation =
  | { status: 'ok'; hostIdentity: string }
  | { status: 'unreachable' }
  | { status: 'timeout' }
  | { status: 'unknown' }

const CONNECT_TIMEOUT_MS = 10000
const LOGIN_TIMEOUT_MS = 15000

export function tlsSha256Fingerprint(certificate: Buffer): string {
  return `SHA256:${createHash('sha256').update(certificate).digest('base64').replace(/=+$/g, '')}`
}

function buildX224ConnectionRequest(): Buffer {
  const negotiation = Buffer.alloc(8)
  negotiation[0] = 0x01
  negotiation[1] = 0x00
  negotiation.writeUInt16LE(8, 2)
  negotiation.writeUInt32LE(0x00000001, 4)

  const x224 = Buffer.alloc(7)
  x224[0] = 6 + negotiation.length
  x224[1] = 0xe0
  x224.writeUInt16BE(0, 2)
  x224.writeUInt16BE(0, 4)
  x224[6] = 0

  const packet = Buffer.alloc(4)
  packet[0] = 0x03
  packet[1] = 0x00
  packet.writeUInt16BE(4 + x224.length + negotiation.length, 2)
  return Buffer.concat([packet, x224, negotiation])
}

function readExactly(socket: net.Socket, timeoutMs: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup()
      reject(new Error('Timed out'))
    }, timeoutMs)

    const onData = (chunk: Buffer) => {
      cleanup()
      resolve(chunk)
    }
    const onError = (error: Error) => {
      cleanup()
      reject(error)
    }
    const onClose = () => {
      cleanup()
      reject(new Error('Connection closed'))
    }
    const cleanup = () => {
      clearTimeout(timer)
      socket.off('data', onData)
      socket.off('error', onError)
      socket.off('close', onClose)
    }

    socket.once('data', onData)
    socket.once('error', onError)
    socket.once('close', onClose)
  })
}

export function observeXrdpCertificate(address: string, port: number): Promise<CertificateObservation> {
  return new Promise((resolve) => {
    const socket = net.connect({ host: address, port })
    let settled = false

    const finish = (result: CertificateObservation) => {
      if (settled) {
        return
      }
      settled = true
      socket.destroy()
      resolve(result)
    }

    const timer = setTimeout(() => finish({ status: 'timeout' }), CONNECT_TIMEOUT_MS)

    socket.once('error', () => {
      clearTimeout(timer)
      finish({ status: 'unreachable' })
    })
    socket.once('timeout', () => {
      clearTimeout(timer)
      finish({ status: 'timeout' })
    })
    socket.setTimeout(CONNECT_TIMEOUT_MS)

    socket.once('connect', () => {
      void (async () => {
        try {
          socket.write(buildX224ConnectionRequest())
          const response = await readExactly(socket, CONNECT_TIMEOUT_MS)
          if (response.length < 19 || response[11] !== 0x02 || response.readUInt32LE(15) !== 1) {
            clearTimeout(timer)
            finish({ status: 'unknown' })
            return
          }

          const tlsSocket = tls.connect({
            socket,
            rejectUnauthorized: false,
          })
          tlsSocket.once('secureConnect', () => {
            const certificate = tlsSocket.getPeerCertificate().raw
            clearTimeout(timer)
            if (!certificate) {
              tlsSocket.destroy()
              finish({ status: 'unknown' })
              return
            }
            const hostIdentity = tlsSha256Fingerprint(certificate)
            tlsSocket.destroy()
            finish({ status: 'ok', hostIdentity })
          })
          tlsSocket.once('error', () => {
            clearTimeout(timer)
            finish({ status: 'unknown' })
          })
        } catch (error) {
          clearTimeout(timer)
          if (error instanceof Error && error.message.includes('Timed out')) {
            finish({ status: 'timeout' })
            return
          }
          finish({ status: 'unreachable' })
        }
      })()
    })
  })
}

export class TcpTransport extends EventTarget implements RdpTransport {
  readyState = 0
  binaryType = 'arraybuffer'
  readonly #socket: net.Socket
  #closeSent = false

  constructor(host: string, port: number) {
    super()
    this.#socket = net.connect({ host, port, noDelay: true })
    this.#socket.on('connect', () => {
      this.readyState = 1
      this.dispatchEvent(new Event('open'))
    })
    this.#socket.on('data', (chunk: Buffer) => {
      const bytes = new Uint8Array(chunk.byteLength)
      bytes.set(chunk)
      this.dispatchEvent(new MessageEvent('message', { data: bytes.buffer }))
    })
    this.#socket.on('error', (error: Error) => {
      this.dispatchEvent(new Event('error'))
      this.#reportClose(1006, error.message, false)
    })
    this.#socket.on('close', () => {
      this.#reportClose(1006, 'The host closed the TCP connection.', false)
    })
  }

  send(data: string | ArrayBufferLike | ArrayBufferView | Blob): void {
    if (typeof data === 'string' || data instanceof Blob || this.readyState !== 1) {
      return
    }
    if (ArrayBuffer.isView(data)) {
      this.#socket.write(new Uint8Array(data.buffer, data.byteOffset, data.byteLength))
      return
    }
    if (data instanceof ArrayBuffer) {
      this.#socket.write(new Uint8Array(data))
    }
  }

  close(code = 1000, reason = ''): void {
    if (this.readyState >= 2) {
      return
    }
    this.readyState = 2
    this.#socket.destroy()
    this.#reportClose(code, reason, code === 1000)
  }

  #reportClose(code: number, reason: string, wasClean: boolean): void {
    if (this.#closeSent) {
      return
    }
    this.#closeSent = true
    this.readyState = 3
    const event = new Event('close') as Event & { code: number; reason: string; wasClean: boolean }
    event.code = code
    event.reason = reason
    event.wasClean = wasClean
    this.dispatchEvent(event)
  }
}

function classifyConnectFailure(message: string): VerifyOutcome {
  const text = message.toLowerCase()
  if (text.includes('timed out') || text.includes('timeout')) {
    return 'TIMEOUT'
  }
  if (
    text.includes('econnrefused') ||
    text.includes('ehostunreach') ||
    text.includes('enetunreach') ||
    text.includes('enotfound') ||
    text.includes('unreachable') ||
    text.includes('closed the tcp connection')
  ) {
    return 'UNREACHABLE'
  }
  return 'UNKNOWN'
}

export async function withMutedRdpLogs<T>(work: () => Promise<T>): Promise<T> {
  const originalInfo = console.info
  console.info = (...args: unknown[]) => {
    if (typeof args[0] === 'string' && args[0].startsWith('[RDP]')) {
      return
    }
    originalInfo.apply(console, args)
  }
  try {
    return await work()
  } finally {
    console.info = originalInfo
  }
}

function wait(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms)
  })
}

async function loginToXrdp(input: RdpVerifyInput): Promise<VerifyOutcome> {
  return withMutedRdpLogs(
    () =>
      new Promise((resolve) => {
        let settled = false
        let reachedReady = false
        const client = new RdpClient(`tcp://${input.address}:${input.port}`, {
          width: 800,
          height: 600,
          username: input.username,
          password: input.password,
          domain: '',
          security: 'tls',
          clientName: 'pam-verify',
          clipboard: true,
          audio: false,
          openTransport: () => new TcpTransport(input.address, input.port),
        })

        const finish = (outcome: VerifyOutcome) => {
          if (settled) {
            return
          }
          settled = true
          client.disconnect()
          resolve(outcome)
        }

        const timer = setTimeout(() => {
          finish(reachedReady ? 'AUTH_REJECTED' : 'TIMEOUT')
        }, LOGIN_TIMEOUT_MS)

        client.addEventListener('ready', () => {
          reachedReady = true
        })
        client.addEventListener('error', (event) => {
          clearTimeout(timer)
          finish(classifyConnectFailure(event.detail.message))
        })
        client.addEventListener('close', (event) => {
          if (settled) {
            return
          }
          clearTimeout(timer)
          if (reachedReady) {
            finish('AUTH_REJECTED')
            return
          }
          finish(classifyConnectFailure(event.detail.message))
        })

        void (async () => {
          const deadline = Date.now() + LOGIN_TIMEOUT_MS
          while (!settled && Date.now() < deadline) {
            if (client.clipboardShared) {
              clearTimeout(timer)
              finish('VERIFIED')
              return
            }
            await wait(200)
          }
        })()
      }),
  )
}

export async function verifyDebianXrdpPassword(input: RdpVerifyInput): Promise<RdpVerifyResult> {
  const observed = await observeXrdpCertificate(input.address, input.port)
  if (observed.status === 'unreachable') {
    return { outcome: 'UNREACHABLE', hostIdentity: null }
  }
  if (observed.status === 'timeout') {
    return { outcome: 'TIMEOUT', hostIdentity: null }
  }
  if (observed.status !== 'ok') {
    return { outcome: 'UNKNOWN', hostIdentity: null }
  }
  if (input.expectedHostIdentity && input.expectedHostIdentity !== observed.hostIdentity) {
    return { outcome: 'HOST_IDENTITY_ERROR', hostIdentity: observed.hostIdentity }
  }

  const outcome = await loginToXrdp(input)
  return {
    outcome,
    hostIdentity: observed.hostIdentity,
  }
}
