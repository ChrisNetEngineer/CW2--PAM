import { FitAddon } from '@xterm/addon-fit'
import { Terminal } from '@xterm/xterm'
import { useEffect, useRef, useState } from 'react'
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router'
import { fetchPrivilegedSession, sessionSocketUrl, type PrivilegedSession } from '@/lib/api'
import '@xterm/xterm/css/xterm.css'

type SessionLocationState = {
  ticket?: string
}

type SocketMessage = {
  v?: number
  type?: string
  data?: string
  status?: string
  message?: string
  reasonCode?: string
  width?: number
  height?: number
}

function canvasPoint(canvas: HTMLCanvasElement, clientX: number, clientY: number): { x: number; y: number } {
  const rect = canvas.getBoundingClientRect()
  const x = Math.floor(((clientX - rect.left) * canvas.width) / Math.max(rect.width, 1))
  const y = Math.floor(((clientY - rect.top) * canvas.height) / Math.max(rect.height, 1))
  return {
    x: Math.min(canvas.width - 1, Math.max(0, x)),
    y: Math.min(canvas.height - 1, Math.max(0, y)),
  }
}

export function SessionPage() {
  const navigate = useNavigate()
  const [params] = useSearchParams()
  const location = useLocation()
  const sessionId = params.get('id')
  const ticket = (location.state as SessionLocationState | null)?.ticket ?? null
  const terminalHost = useRef<HTMLDivElement | null>(null)
  const canvasRef = useRef<HTMLCanvasElement | null>(null)
  const socketRef = useRef<WebSocket | null>(null)
  const redirectTimer = useRef<number | null>(null)
  const [session, setSession] = useState<PrivilegedSession | null>(null)
  const [status, setStatus] = useState('Waiting')
  const [error, setError] = useState<string | null>(null)
  const [disconnectedNotice, setDisconnectedNotice] = useState(false)
  const [terminatedNotice, setTerminatedNotice] = useState(false)

  useEffect(() => {
    document.title = 'Session'
    document.documentElement.classList.add('session-lock')
    return () => {
      document.documentElement.classList.remove('session-lock')
    }
  }, [])

  useEffect(() => {
    return () => {
      if (redirectTimer.current !== null) {
        window.clearTimeout(redirectTimer.current)
      }
    }
  }, [])

  useEffect(() => {
    if (!sessionId) {
      setError('Start a session from Accounts.')
      return
    }
    fetchPrivilegedSession(sessionId)
      .then(setSession)
      .catch((caught: unknown) => {
        setError(caught instanceof Error ? caught.message : 'Unable to load the session.')
      })
  }, [sessionId])

  useEffect(() => {
    if (!sessionId || !ticket || !session) {
      return
    }

    let cancelled = false
    let authenticated = false
    let socket: WebSocket | null = null
    let terminal: Terminal | null = null
    let input: { dispose: () => void } | null = null
    let observer: ResizeObserver | null = null
    const canvas = canvasRef.current
    const desktop = session.protocol === 'RDP'

    const sendJson = (message: Record<string, string | number | boolean>) => {
      if (authenticated && socket && socket.readyState === WebSocket.OPEN) {
        socket.send(JSON.stringify({ v: 1, ...message }))
      }
    }

    const sendResize = () => {
      if (!terminal) {
        return
      }
      if (!authenticated || !socket || socket.readyState !== WebSocket.OPEN) {
        return
      }
      socket.send(
        JSON.stringify({
          v: 1,
          type: 'resize',
          cols: Math.min(300, Math.max(20, terminal.cols)),
          rows: Math.min(100, Math.max(5, terminal.rows)),
        }),
      )
    }

    if (!desktop) {
      if (!terminalHost.current) {
        return
      }
      terminal = new Terminal({
        cursorBlink: true,
        convertEol: true,
        fontFamily: 'Consolas, "Courier New", monospace',
        fontSize: 14,
      })
      const fit = new FitAddon()
      terminal.loadAddon(fit)
      terminal.open(terminalHost.current)
      fit.fit()
      observer = new ResizeObserver(() => {
        fit.fit()
        sendResize()
      })
      observer.observe(terminalHost.current)
    }

    const startTimer = window.setTimeout(() => {
      if (cancelled) {
        return
      }
      socket = new WebSocket(sessionSocketUrl())
      socket.binaryType = 'arraybuffer'
      socketRef.current = socket

      socket.addEventListener('open', () => {
        if (cancelled || !socket || socket.readyState !== WebSocket.OPEN) {
          socket?.close()
          return
        }
        setStatus('Authenticating')
        socket.send(JSON.stringify({ v: 1, type: 'auth', sessionId, ticket }))
      })

      socket.addEventListener('message', (event) => {
        if (event.data instanceof ArrayBuffer) {
          if (!canvas) {
            return
          }
          const bytes = new Uint8Array(event.data)
          if (bytes.length < 9 || bytes[0] !== 1) {
            return
          }
          const view = new DataView(event.data)
          const left = view.getUint16(1, true)
          const top = view.getUint16(3, true)
          const width = view.getUint16(5, true)
          const height = view.getUint16(7, true)
          const rgba = bytes.subarray(9)
          if (rgba.length < width * height * 4) {
            return
          }
          const context = canvas.getContext('2d')
          if (!context) {
            return
          }
          context.putImageData(new ImageData(new Uint8ClampedArray(rgba.subarray(0, width * height * 4)), width, height), left, top)
          return
        }

        let message: SocketMessage
        try {
          message = JSON.parse(String(event.data)) as SocketMessage
        } catch {
          return
        }
        if (message.type === 'output' && message.data && terminal) {
          terminal.write(message.data)
          return
        }
        if (message.type === 'desktop' && canvas && message.width && message.height) {
          canvas.width = message.width
          canvas.height = message.height
          return
        }
        if (message.type === 'state' && message.status) {
          authenticated = true
          setStatus(message.status === 'active' ? 'Connected' : message.status)
          if (message.status === 'active' && terminal) {
            sendResize()
          }
          if (message.status === 'active' && canvas) {
            canvas.focus()
          }
          if (message.status === 'closed' && message.reasonCode === 'ADMIN_TERMINATED') {
            setTerminatedNotice(true)
            setDisconnectedNotice(true)
            redirectTimer.current = window.setTimeout(() => {
              void navigate('/accounts')
            }, 1500)
          }
          return
        }
        if (message.type === 'error') {
          setError(message.message ?? 'The session could not be opened.')
          setStatus('Failed')
        }
      })

      socket.addEventListener('close', () => {
        if (!cancelled) {
          setStatus((current) => (current === 'Failed' ? current : 'Closed'))
        }
      })

      if (terminal) {
        input = terminal.onData((data) => {
          sendJson({ type: 'input', data })
        })
      }
    }, 75)

    const onPointerMove = (event: PointerEvent) => {
      if (!canvas) {
        return
      }
      const point = canvasPoint(canvas, event.clientX, event.clientY)
      sendJson({ type: 'pointer', x: point.x, y: point.y })
    }
    const onPointerDown = (event: PointerEvent) => {
      if (!canvas) {
        return
      }
      canvas.focus()
      canvas.setPointerCapture(event.pointerId)
      const point = canvasPoint(canvas, event.clientX, event.clientY)
      sendJson({ type: 'mouse', button: event.button, pressed: true, x: point.x, y: point.y })
    }
    const onPointerUp = (event: PointerEvent) => {
      if (!canvas) {
        return
      }
      const point = canvasPoint(canvas, event.clientX, event.clientY)
      sendJson({ type: 'mouse', button: event.button, pressed: false, x: point.x, y: point.y })
    }
    const onWheel = (event: WheelEvent) => {
      if (!canvas) {
        return
      }
      event.preventDefault()
      const point = canvasPoint(canvas, event.clientX, event.clientY)
      const delta = event.deltaY === 0 ? 0 : event.deltaY > 0 ? 1 : -1
      if (delta !== 0) {
        sendJson({ type: 'wheel', delta, x: point.x, y: point.y })
      }
    }
    const onKey = (pressed: boolean) => (event: KeyboardEvent) => {
      if (!desktop) {
        return
      }
      event.preventDefault()
      sendJson({ type: 'key', code: event.code, pressed })
    }
    const onKeyDown = onKey(true)
    const onKeyUp = onKey(false)
    const onContextMenu = (event: Event) => {
      event.preventDefault()
    }

    if (canvas) {
      canvas.addEventListener('pointermove', onPointerMove)
      canvas.addEventListener('pointerdown', onPointerDown)
      canvas.addEventListener('pointerup', onPointerUp)
      canvas.addEventListener('wheel', onWheel, { passive: false })
      canvas.addEventListener('keydown', onKeyDown)
      canvas.addEventListener('keyup', onKeyUp)
      canvas.addEventListener('contextmenu', onContextMenu)
    }

    return () => {
      cancelled = true
      window.clearTimeout(startTimer)
      input?.dispose()
      observer?.disconnect()
      if (canvas) {
        canvas.removeEventListener('pointermove', onPointerMove)
        canvas.removeEventListener('pointerdown', onPointerDown)
        canvas.removeEventListener('pointerup', onPointerUp)
        canvas.removeEventListener('wheel', onWheel)
        canvas.removeEventListener('keydown', onKeyDown)
        canvas.removeEventListener('keyup', onKeyUp)
        canvas.removeEventListener('contextmenu', onContextMenu)
      }
      if (authenticated && socket && socket.readyState === WebSocket.OPEN) {
        socket.send(JSON.stringify({ v: 1, type: 'disconnect' }))
      }
      socket?.close()
      socketRef.current = null
      terminal?.dispose()
    }
  }, [sessionId, ticket, session, navigate])

  function handleDisconnect() {
    if (disconnectedNotice) {
      return
    }
    const socket = socketRef.current
    if (socket && socket.readyState === WebSocket.OPEN) {
      socket.send(JSON.stringify({ v: 1, type: 'disconnect' }))
      socket.close()
    }
    setStatus('Closed')
    setDisconnectedNotice(true)
    redirectTimer.current = window.setTimeout(() => {
      void navigate('/accounts')
    }, 1500)
  }

  const desktop = session?.protocol === 'RDP'

  return (
    <section className="flex h-full min-h-0 w-full flex-col">
      <div className="flex shrink-0 flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0">
          <p className="text-sm font-medium text-brand">Remote session</p>
          <h2 className="mt-1 truncate text-xl font-semibold tracking-tight sm:text-2xl">
            {session ? `${session.username} on ${session.targetName}` : 'Remote session'}
          </h2>
          <p className="mt-1 text-sm text-muted">Status: {status}</p>
        </div>
        <div className="flex shrink-0 flex-col gap-2 sm:flex-row">
          <Link
            to="/accounts"
            className="inline-flex items-center justify-center rounded-xl border border-line bg-white px-3 py-2 text-sm font-medium hover:bg-slate-50"
          >
            Back to accounts
          </Link>
          <button
            type="button"
            onClick={handleDisconnect}
            disabled={disconnectedNotice}
            className="inline-flex items-center justify-center rounded-xl bg-brand px-3 py-2 text-sm font-medium text-white hover:bg-brand-strong disabled:opacity-70"
          >
            Disconnect
          </button>
        </div>
      </div>

      {error ? (
        <p role="alert" className="mt-3 shrink-0 rounded-xl border border-line bg-slate-50 px-4 py-3 text-sm">
          {error}
        </p>
      ) : null}

      {!ticket ? (
        <p className="mt-3 shrink-0 rounded-xl border border-line bg-slate-50 px-4 py-3 text-sm">
          Start the session again from Accounts. A refresh cannot reuse the previous connect ticket.
        </p>
      ) : null}

      {disconnectedNotice ? (
        <p role="status" className="mt-3 shrink-0 rounded-xl border border-line bg-slate-50 px-4 py-3 text-sm">
          {terminatedNotice
            ? 'An administrator ended this session. Returning to Accounts.'
            : 'The session is disconnected. Returning to Accounts.'}
        </p>
      ) : null}

      {desktop ? (
        <div className="mt-3 flex min-h-0 flex-1 items-center justify-center overflow-hidden">
          <canvas
            ref={canvasRef}
            tabIndex={0}
            width={1024}
            height={768}
            className="block max-h-full max-w-full rounded-xl border border-line bg-black outline-none"
          />
        </div>
      ) : (
        <div ref={terminalHost} className="mt-3 min-h-0 flex-1 overflow-hidden rounded-xl border border-line bg-black p-2" />
      )}
    </section>
  )
}
