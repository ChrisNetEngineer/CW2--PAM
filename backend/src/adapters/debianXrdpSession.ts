import { decodeBitmapRect, RdpClient, type BitmapRect } from 'ai-remote/protocols/rdp'
import { observeXrdpCertificate, TcpTransport, withMutedRdpLogs } from './debianXrdp.js'

export type XrdpDesktopFailure = 'AUTH_REJECTED' | 'UNREACHABLE' | 'HOST_IDENTITY_ERROR' | 'TIMEOUT' | 'UNKNOWN'

export class XrdpDesktopError extends Error {
  readonly code: XrdpDesktopFailure

  constructor(code: XrdpDesktopFailure, message: string) {
    super(message)
    this.code = code
  }
}

export type XrdpBitmap = {
  left: number
  top: number
  width: number
  height: number
  rgba: Uint8ClampedArray
}

export type XrdpDesktop = {
  width: number
  height: number
  sendKey(code: string, pressed: boolean): void
  sendMouseMove(x: number, y: number): void
  sendMouseButton(button: number, pressed: boolean, x: number, y: number): void
  sendWheel(delta: number, x: number, y: number): void
  close(): void
}

type OpenDesktopInput = {
  address: string
  port: number
  username: string
  password: string
  expectedHostIdentity: string
  onBitmap: (bitmap: XrdpBitmap) => void
  onResize: (width: number, height: number) => void
  onClose: () => void
}

const DESKTOP_WIDTH = 1024
const DESKTOP_HEIGHT = 768
const LOGIN_TIMEOUT_MS = 20000

function wait(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms)
  })
}

function classifyConnectFailure(message: string): XrdpDesktopFailure {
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

function decodeRect(rect: BitmapRect, palette: Uint8Array | null): XrdpBitmap | null {
  try {
    const rgba = decodeBitmapRect(rect, palette)
    if (rect.width <= 0 || rect.height <= 0 || rgba.length < rect.width * rect.height * 4) {
      return null
    }
    return {
      left: rect.left,
      top: rect.top,
      width: rect.width,
      height: rect.height,
      rgba,
    }
  } catch {
    return null
  }
}

export async function openDebianXrdpDesktop(input: OpenDesktopInput): Promise<XrdpDesktop> {
  const observed = await observeXrdpCertificate(input.address, input.port)
  if (observed.status === 'unreachable') {
    throw new XrdpDesktopError('UNREACHABLE', 'The target could not be reached.')
  }
  if (observed.status === 'timeout') {
    throw new XrdpDesktopError('TIMEOUT', 'The target did not respond in time.')
  }
  if (observed.status !== 'ok') {
    throw new XrdpDesktopError('UNKNOWN', 'The XRDP session could not be opened.')
  }
  if (observed.hostIdentity !== input.expectedHostIdentity) {
    throw new XrdpDesktopError('HOST_IDENTITY_ERROR', 'The target host identity does not match the recorded certificate.')
  }

  return withMutedRdpLogs(
    () =>
      new Promise((resolve, reject) => {
        let settled = false
        let reachedReady = false
        let width = DESKTOP_WIDTH
        let height = DESKTOP_HEIGHT
        let palette: Uint8Array | null = null
        const pending: XrdpBitmap[] = []
        const client = new RdpClient(`tcp://${input.address}:${input.port}`, {
          width: DESKTOP_WIDTH,
          height: DESKTOP_HEIGHT,
          username: input.username,
          password: input.password,
          domain: '',
          security: 'tls',
          clientName: 'pam-session',
          clipboard: true,
          audio: false,
          openTransport: () => new TcpTransport(input.address, input.port),
        })

        const desktop: XrdpDesktop = {
          get width() {
            return width
          },
          get height() {
            return height
          },
          sendKey(code, pressed) {
            client.sendKeyByCode(code, pressed)
          },
          sendMouseMove(x, y) {
            client.sendMouseMove(x, y)
          },
          sendMouseButton(button, pressed, x, y) {
            client.sendMouseButton(button, pressed, x, y)
          },
          sendWheel(delta, x, y) {
            client.sendWheel(delta, x, y)
          },
          close() {
            client.disconnect()
          },
        }

        const fail = (code: XrdpDesktopFailure, message: string) => {
          if (settled) {
            return
          }
          settled = true
          client.disconnect()
          reject(new XrdpDesktopError(code, message))
        }

        const succeed = () => {
          if (settled) {
            return
          }
          settled = true
          for (const bitmap of pending) {
            input.onBitmap(bitmap)
          }
          pending.length = 0
          client.refresh()
          resolve(desktop)
        }

        client.addEventListener('ready', (event) => {
          reachedReady = true
          width = event.detail.width
          height = event.detail.height
          input.onResize(width, height)
        })
        client.addEventListener('resize', (event) => {
          width = event.detail.width
          height = event.detail.height
          input.onResize(width, height)
        })
        client.addEventListener('palette', (event) => {
          palette = event.detail
        })
        client.addEventListener('bitmap', (event) => {
          if (event.detail.palette) {
            palette = event.detail.palette
          }
          for (const rect of event.detail.rects) {
            const bitmap = decodeRect(rect, palette)
            if (!bitmap) {
              continue
            }
            if (!settled) {
              pending.push(bitmap)
              continue
            }
            input.onBitmap(bitmap)
          }
        })
        client.addEventListener('error', (event) => {
          if (!settled) {
            fail(classifyConnectFailure(event.detail.message), 'The XRDP session could not be opened.')
            return
          }
          input.onClose()
        })
        client.addEventListener('close', (event) => {
          if (!settled) {
            fail(
              reachedReady ? 'AUTH_REJECTED' : classifyConnectFailure(event.detail.message),
              reachedReady ? 'The target rejected the stored password.' : 'The XRDP session could not be opened.',
            )
            return
          }
          input.onClose()
        })

        void (async () => {
          const deadline = Date.now() + LOGIN_TIMEOUT_MS
          while (!settled && Date.now() < deadline) {
            if (client.clipboardShared) {
              succeed()
              return
            }
            await wait(200)
          }
          if (!settled) {
            fail(reachedReady ? 'AUTH_REJECTED' : 'TIMEOUT', 'The XRDP session could not be opened.')
          }
        })()
      }),
  )
}
