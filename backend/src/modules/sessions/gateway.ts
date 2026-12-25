import { randomUUID } from 'node:crypto'
import type { IncomingMessage, Server } from 'node:http'
import type { Pool } from 'pg'
import { WebSocketServer, type WebSocket } from 'ws'
import { z } from 'zod'
import { openDebianSshShell, SshShellError, type SshShell } from '../../adapters/debianSshSession.js'
import { openDebianXrdpDesktop, XrdpDesktopError, type XrdpDesktop } from '../../adapters/debianXrdpSession.js'
import type { AppConfig } from '../../config/env.js'
import { accountAccessOpenSql } from '../../security/accessWindow.js'
import { decryptCredential } from '../../security/vault.js'
import { digestToken } from '../../security/tokens.js'
import { writeAuditEvent } from '../audit/write.js'
import { recoverAccountIfNeeded } from '../accounts/recover.js'
import { rotateManagedAccount } from '../accounts/rotate.js'
import { loadSession } from '../auth/session.js'
import { flushSessionInput, noteSessionInput, rdpKeyText, type KeyState } from './inputLog.js'

const MAX_INPUT_BYTES = 16 * 1024
const MAX_CONTROL_BYTES = 4 * 1024
const MAX_BUFFERED_BYTES = 1024 * 1024
const AUTH_TIMEOUT_MS = 5000
const IDLE_TIMEOUT_MS = 10 * 60 * 1000
const ABSOLUTE_TIMEOUT_MS = 60 * 60 * 1000

const authMessageSchema = z
  .object({
    v: z.literal(1),
    type: z.literal('auth'),
    sessionId: z.string().uuid(),
    ticket: z.string().min(1).max(128),
  })
  .strict()

const inputMessageSchema = z
  .object({
    v: z.literal(1),
    type: z.literal('input'),
    data: z.string().max(MAX_INPUT_BYTES),
  })
  .strict()

const resizeMessageSchema = z
  .object({
    v: z.literal(1),
    type: z.literal('resize'),
    cols: z.number().int().min(20).max(300),
    rows: z.number().int().min(5).max(100),
  })
  .strict()

const disconnectMessageSchema = z
  .object({
    v: z.literal(1),
    type: z.literal('disconnect'),
  })
  .strict()

const pointerMessageSchema = z
  .object({
    v: z.literal(1),
    type: z.literal('pointer'),
    x: z.number().int().min(0).max(4096),
    y: z.number().int().min(0).max(4096),
  })
  .strict()

const mouseMessageSchema = z
  .object({
    v: z.literal(1),
    type: z.literal('mouse'),
    button: z.number().int().min(0).max(2),
    pressed: z.boolean(),
    x: z.number().int().min(0).max(4096),
    y: z.number().int().min(0).max(4096),
  })
  .strict()

const wheelMessageSchema = z
  .object({
    v: z.literal(1),
    type: z.literal('wheel'),
    delta: z.number().int().min(-20).max(20),
    x: z.number().int().min(0).max(4096),
    y: z.number().int().min(0).max(4096),
  })
  .strict()

const keyMessageSchema = z
  .object({
    v: z.literal(1),
    type: z.literal('key'),
    code: z.string().min(1).max(32),
    pressed: z.boolean(),
  })
  .strict()

type TicketRow = {
  session_id: string
  account_id: string
  safe_id: string
  username: string
  address: string
  port: number
  protocol: 'SSH' | 'RDP'
  host_identity: string | null
  credential_version: number
  key_id: string
  ciphertext: Buffer
  nonce: Buffer
  auth_tag: Buffer
  lease_id: string | null
  rotate_after_use: boolean
  access_open: boolean
}

type TerminateActor = {
  actorId: string
  requestId: string
  sourceIp: string | null
}

type LiveSession = {
  close: (reason: string, terminator?: TerminateActor) => Promise<void>
}

const liveSessions = new Map<string, LiveSession>()

function send(socket: WebSocket, message: Record<string, string | number>): void {
  if (socket.readyState === socket.OPEN) {
    socket.send(JSON.stringify({ v: 1, ...message }))
  }
}

function sendBitmap(socket: WebSocket, left: number, top: number, width: number, height: number, rgba: Uint8ClampedArray): void {
  if (socket.readyState !== socket.OPEN) {
    return
  }
  const header = Buffer.alloc(9)
  header[0] = 1
  header.writeUInt16LE(left, 1)
  header.writeUInt16LE(top, 3)
  header.writeUInt16LE(width, 5)
  header.writeUInt16LE(height, 7)
  socket.send(Buffer.concat([header, Buffer.from(rgba.buffer, rgba.byteOffset, rgba.byteLength)]))
}

function cookieValue(header: string | undefined, name: string): string | undefined {
  if (!header) {
    return undefined
  }
  for (const part of header.split(';')) {
    const [key, ...rest] = part.trim().split('=')
    if (key === name) {
      return decodeURIComponent(rest.join('='))
    }
  }
  return undefined
}

async function failSession(
  pool: Pool,
  input: {
    sessionId: string
    accountId: string
    actorId: string
    safeId: string | null
    leaseId: string | null
    reasonCode: string
    requestId: string
    sourceIp: string | null
  },
): Promise<void> {
  const client = await pool.connect()
  try {
    await client.query('BEGIN')
    await client.query(
      `UPDATE sessions
          SET status = 'failed',
              ended_at = NOW(),
              end_reason = $2
        WHERE id = $1
          AND status IN ('requested', 'connecting', 'active')`,
      [input.sessionId, input.reasonCode],
    )
    if (input.leaseId) {
      await client.query(`DELETE FROM account_leases WHERE account_id = $1 AND lease_id = $2`, [input.accountId, input.leaseId])
    }
    await writeAuditEvent(client, {
      actorId: input.actorId,
      actorType: 'user',
      action: 'session.failed',
      outcome: 'failure',
      requestId: input.requestId,
      sourceIp: input.sourceIp,
      reasonCode: input.reasonCode,
      safeId: input.safeId,
      accountId: input.accountId,
      sessionId: input.sessionId,
    })
    await client.query('COMMIT')
  } catch (error) {
    await client.query('ROLLBACK')
    throw error
  } finally {
    client.release()
  }
}

async function closeSession(
  pool: Pool,
  input: {
    sessionId: string
    accountId: string
    actorId: string
    safeId: string
    leaseId: string | null
    reasonCode: string
    requestId: string
    sourceIp: string | null
    terminator?: TerminateActor
  },
): Promise<void> {
  const client = await pool.connect()
  try {
    await client.query('BEGIN')
    const updated = await client.query(
      `UPDATE sessions
          SET status = 'closed',
              ended_at = NOW(),
              end_reason = $2,
              last_activity_at = NOW()
        WHERE id = $1
          AND status IN ('requested', 'connecting', 'active', 'closing')
        RETURNING id`,
      [input.sessionId, input.reasonCode],
    )
    if (updated.rowCount) {
      if (input.leaseId) {
        await client.query(`DELETE FROM account_leases WHERE account_id = $1 AND lease_id = $2`, [input.accountId, input.leaseId])
      }
      await writeAuditEvent(client, {
        actorId: input.terminator?.actorId ?? input.actorId,
        actorType: 'user',
        action: input.terminator ? 'session.terminated' : 'session.closed',
        outcome: 'success',
        requestId: input.terminator?.requestId ?? input.requestId,
        sourceIp: input.terminator?.sourceIp ?? input.sourceIp,
        reasonCode: input.reasonCode,
        safeId: input.safeId,
        accountId: input.accountId,
        sessionId: input.sessionId,
      })
    }
    await client.query('COMMIT')
  } catch (error) {
    await client.query('ROLLBACK')
    throw error
  } finally {
    client.release()
  }
}

async function handleAuthenticatedSocket(
  pool: Pool,
  config: AppConfig,
  socket: WebSocket,
  ticket: TicketRow,
  actorId: string,
  sourceIp: string | null,
): Promise<void> {
  const requestId = randomUUID()
  if (ticket.protocol === 'RDP') {
    try {
      await handleRdpSocket(pool, config, socket, ticket, actorId, sourceIp)
    } catch {
      socket.close(1011)
    }
    return
  }

  let shell: SshShell | null = null
  let finished = false
  let password = ''
  let idle = setTimeout(() => finish('IDLE_TIMEOUT'), IDLE_TIMEOUT_MS)
  const absolute = setTimeout(() => finish('ABSOLUTE_TIMEOUT'), ABSOLUTE_TIMEOUT_MS)
  const heartbeat = setInterval(() => {
    if (socket.readyState === socket.OPEN) {
      socket.ping()
    }
  }, 15000)

  const bumpIdle = () => {
    clearTimeout(idle)
    idle = setTimeout(() => finish('IDLE_TIMEOUT'), IDLE_TIMEOUT_MS)
  }

  let closePromise = Promise.resolve()
  const finish = (reason: string, terminator?: TerminateActor) => {
    if (finished) {
      return
    }
    finished = true
    clearTimeout(idle)
    clearTimeout(absolute)
    clearInterval(heartbeat)
    liveSessions.delete(ticket.session_id)
    flushSessionInput(pool, ticket.session_id)
    shell?.close()
    shell = null
    password = ''
    send(socket, { type: 'state', status: 'closed', reasonCode: reason })
    socket.close(1000)
    closePromise = closeSession(pool, {
      sessionId: ticket.session_id,
      accountId: ticket.account_id,
      actorId,
      safeId: ticket.safe_id,
      leaseId: ticket.lease_id,
      reasonCode: reason,
      requestId,
      sourceIp,
      ...(terminator ? { terminator } : {}),
    })
      .then(async () => {
        await recoverAccountIfNeeded(pool, config, {
          accountId: ticket.account_id,
          actorId,
          requestId,
          sourceIp,
        })
      })
      .catch(() => undefined)
  }

  liveSessions.set(ticket.session_id, {
    close: async (reason, terminator) => {
      finish(reason, terminator)
      await closePromise
    },
  })
  send(socket, { type: 'state', status: 'connecting' })

  if (!ticket.host_identity || ticket.key_id !== config.vault.keyId) {
    await failSession(pool, {
      sessionId: ticket.session_id,
      accountId: ticket.account_id,
      actorId,
      safeId: ticket.safe_id,
      leaseId: ticket.lease_id,
      reasonCode: 'UNAVAILABLE',
      requestId,
      sourceIp,
    })
    send(socket, { type: 'error', code: 'UNAVAILABLE', message: 'The stored credential cannot be used.' })
    socket.close(1008)
    liveSessions.delete(ticket.session_id)
    finished = true
    clearTimeout(idle)
    clearTimeout(absolute)
    clearInterval(heartbeat)
    return
  }

  password = decryptCredential(config.vault.key, ticket.account_id, ticket.credential_version, {
    keyId: ticket.key_id,
    nonce: ticket.nonce,
    ciphertext: ticket.ciphertext,
    authTag: ticket.auth_tag,
  })

  try {
    shell = await openDebianSshShell({
      address: ticket.address,
      port: ticket.port,
      username: ticket.username,
      password,
      expectedHostIdentity: ticket.host_identity,
      cols: 80,
      rows: 24,
      onData: (text) => {
        if (socket.bufferedAmount > MAX_BUFFERED_BYTES) {
          finish('OVERLOAD')
          return
        }
        send(socket, { type: 'output', data: text })
      },
      onClose: () => finish('REMOTE_CLOSED'),
    })
  } catch (error) {
    const code = error instanceof SshShellError ? error.code : 'UNKNOWN'
    await failSession(pool, {
      sessionId: ticket.session_id,
      accountId: ticket.account_id,
      actorId,
      safeId: ticket.safe_id,
      leaseId: ticket.lease_id,
      reasonCode: code,
      requestId,
      sourceIp,
    })
    send(socket, { type: 'error', code, message: 'The SSH session could not be opened.' })
    socket.close(1008)
    liveSessions.delete(ticket.session_id)
    finished = true
    clearTimeout(idle)
    clearTimeout(absolute)
    clearInterval(heartbeat)
    return
  } finally {
    password = ''
  }

  const client = await pool.connect()
  try {
    await client.query('BEGIN')
    const activated = await client.query(
      `UPDATE sessions
          SET status = 'active',
              connected_at = NOW(),
              last_activity_at = NOW()
        WHERE id = $1
          AND status = 'connecting'
        RETURNING id`,
      [ticket.session_id],
    )
    if (!activated.rowCount) {
      await client.query('ROLLBACK')
      finish('ADMIN_TERMINATED')
      return
    }
    await writeAuditEvent(client, {
      actorId,
      actorType: 'user',
      action: 'session.connected',
      outcome: 'success',
      requestId,
      sourceIp,
      reasonCode: null,
      safeId: ticket.safe_id,
      accountId: ticket.account_id,
      sessionId: ticket.session_id,
    })
    await client.query('COMMIT')
  } catch (error) {
    await client.query('ROLLBACK')
    finish('UNKNOWN')
    throw error
  } finally {
    client.release()
  }

  if (ticket.rotate_after_use) {
    const sshRotated = await rotateManagedAccount(pool, config, {
      accountId: ticket.account_id,
      actorId,
      requestId,
      sourceIp,
      trigger: 'post_session',
      sessionId: ticket.session_id,
      leaseAlreadyHeld: true,
    }).catch(() => ({ status: 409 as const, message: 'The target password could not be changed.' }))
    if (sshRotated.status !== 200) {
      await recoverAccountIfNeeded(pool, config, {
        accountId: ticket.account_id,
        actorId,
        requestId,
        sourceIp,
      }).catch(() => undefined)
    }
  }

  if (finished) {
    return
  }

  send(socket, { type: 'state', status: 'active' })

  socket.on('message', (data, isBinary) => {
    if (finished || isBinary || socket.bufferedAmount > MAX_BUFFERED_BYTES) {
      finish('OVERLOAD')
      return
    }
    const text = data.toString('utf8')
    if (Buffer.byteLength(text) > MAX_INPUT_BYTES) {
      socket.close(1009)
      finish('OVERSIZED')
      return
    }
    let parsed: unknown
    try {
      parsed = JSON.parse(text)
    } catch {
      socket.close(1008)
      finish('INVALID_MESSAGE')
      return
    }
    if (disconnectMessageSchema.safeParse(parsed).success) {
      finish('CLIENT_DISCONNECT')
      return
    }
    const inputMessage = inputMessageSchema.safeParse(parsed)
    if (inputMessage.success) {
      bumpIdle()
      noteSessionInput(pool, ticket.session_id, inputMessage.data.data)
      shell?.write(inputMessage.data.data)
      void pool.query(`UPDATE sessions SET last_activity_at = NOW() WHERE id = $1`, [ticket.session_id])
      return
    }
    const resize = resizeMessageSchema.safeParse(parsed)
    if (resize.success) {
      shell?.resize(resize.data.cols, resize.data.rows)
      return
    }
    socket.close(1008)
    finish('INVALID_MESSAGE')
  })

  socket.on('close', () => finish('SOCKET_CLOSED'))
}

async function handleRdpSocket(
  pool: Pool,
  config: AppConfig,
  socket: WebSocket,
  ticket: TicketRow,
  actorId: string,
  sourceIp: string | null,
): Promise<void> {
  const requestId = randomUUID()
  let desktop: XrdpDesktop | null = null
  let finished = false
  const keyState: KeyState = { shift: false }
  let password = ''
  let frameWidth = 1024
  let frameHeight = 768
  let framebuffer = new Uint8ClampedArray(frameWidth * frameHeight * 4)
  let frameDirty = false
  let frames: ReturnType<typeof setInterval> | null = null
  let idle = setTimeout(() => finish('IDLE_TIMEOUT'), IDLE_TIMEOUT_MS)
  const absolute = setTimeout(() => finish('ABSOLUTE_TIMEOUT'), ABSOLUTE_TIMEOUT_MS)
  const heartbeat = setInterval(() => {
    if (socket.readyState === socket.OPEN) {
      socket.ping()
    }
  }, 15000)

  const bumpIdle = () => {
    clearTimeout(idle)
    idle = setTimeout(() => finish('IDLE_TIMEOUT'), IDLE_TIMEOUT_MS)
  }

  let closePromise = Promise.resolve()
  const finish = (reason: string, terminator?: TerminateActor) => {
    if (finished) {
      return
    }
    finished = true
    clearTimeout(idle)
    clearTimeout(absolute)
    clearInterval(heartbeat)
    if (frames) {
      clearInterval(frames)
    }
    liveSessions.delete(ticket.session_id)
    flushSessionInput(pool, ticket.session_id)
    desktop?.close()
    desktop = null
    password = ''
    frameDirty = false
    send(socket, { type: 'state', status: 'closed', reasonCode: reason })
    socket.close(1000)
    closePromise = closeSession(pool, {
      sessionId: ticket.session_id,
      accountId: ticket.account_id,
      actorId,
      safeId: ticket.safe_id,
      leaseId: ticket.lease_id,
      reasonCode: reason,
      requestId,
      sourceIp,
      ...(terminator ? { terminator } : {}),
    })
      .then(async () => {
        await recoverAccountIfNeeded(pool, config, {
          accountId: ticket.account_id,
          actorId,
          requestId,
          sourceIp,
        })
      })
      .catch(() => undefined)
  }

  liveSessions.set(ticket.session_id, {
    close: async (reason, terminator) => {
      finish(reason, terminator)
      await closePromise
    },
  })
  send(socket, { type: 'state', status: 'connecting' })

  if (!ticket.host_identity || ticket.key_id !== config.vault.keyId) {
    await failSession(pool, {
      sessionId: ticket.session_id,
      accountId: ticket.account_id,
      actorId,
      safeId: ticket.safe_id,
      leaseId: ticket.lease_id,
      reasonCode: 'UNAVAILABLE',
      requestId,
      sourceIp,
    })
    send(socket, { type: 'error', code: 'UNAVAILABLE', message: 'The stored credential cannot be used.' })
    socket.close(1008)
    liveSessions.delete(ticket.session_id)
    finished = true
    clearTimeout(idle)
    clearTimeout(absolute)
    clearInterval(heartbeat)
    return
  }

  password = decryptCredential(config.vault.key, ticket.account_id, ticket.credential_version, {
    keyId: ticket.key_id,
    nonce: ticket.nonce,
    ciphertext: ticket.ciphertext,
    authTag: ticket.auth_tag,
  })

  try {
    desktop = await openDebianXrdpDesktop({
      address: ticket.address,
      port: ticket.port,
      username: ticket.username,
      password,
      expectedHostIdentity: ticket.host_identity,
      onBitmap: (bitmap) => {
        if (bitmap.left < 0 || bitmap.top < 0 || bitmap.left + bitmap.width > frameWidth || bitmap.top + bitmap.height > frameHeight) {
          return
        }
        for (let row = 0; row < bitmap.height; row += 1) {
          const sourceStart = row * bitmap.width * 4
          const targetStart = ((bitmap.top + row) * frameWidth + bitmap.left) * 4
          framebuffer.set(bitmap.rgba.subarray(sourceStart, sourceStart + bitmap.width * 4), targetStart)
        }
        frameDirty = true
      },
      onResize: (width, height) => {
        frameWidth = width
        frameHeight = height
        framebuffer = new Uint8ClampedArray(frameWidth * frameHeight * 4)
        frameDirty = true
        send(socket, { type: 'desktop', width, height })
      },
      onClose: () => finish('REMOTE_CLOSED'),
    })
  } catch (error) {
    const code = error instanceof XrdpDesktopError ? error.code : 'UNKNOWN'
    await failSession(pool, {
      sessionId: ticket.session_id,
      accountId: ticket.account_id,
      actorId,
      safeId: ticket.safe_id,
      leaseId: ticket.lease_id,
      reasonCode: code,
      requestId,
      sourceIp,
    })
    send(socket, { type: 'error', code, message: 'The XRDP session could not be opened.' })
    socket.close(1008)
    liveSessions.delete(ticket.session_id)
    finished = true
    clearTimeout(idle)
    clearTimeout(absolute)
    clearInterval(heartbeat)
    return
  } finally {
    password = ''
  }

  if (finished) {
    return
  }

  const client = await pool.connect()
  try {
    await client.query('BEGIN')
    const activated = await client.query(
      `UPDATE sessions
          SET status = 'active',
              connected_at = NOW(),
              last_activity_at = NOW()
        WHERE id = $1
          AND status = 'connecting'
        RETURNING id`,
      [ticket.session_id],
    )
    if (!activated.rowCount) {
      await client.query('ROLLBACK')
      finish('ADMIN_TERMINATED')
      return
    }
    await writeAuditEvent(client, {
      actorId,
      actorType: 'user',
      action: 'session.connected',
      outcome: 'success',
      requestId,
      sourceIp,
      reasonCode: null,
      safeId: ticket.safe_id,
      accountId: ticket.account_id,
      sessionId: ticket.session_id,
    })
    await client.query('COMMIT')
  } catch (error) {
    await client.query('ROLLBACK')
    finish('UNKNOWN')
    throw error
  } finally {
    client.release()
  }

  if (ticket.rotate_after_use) {
    const xrdpRotated = await rotateManagedAccount(pool, config, {
      accountId: ticket.account_id,
      actorId,
      requestId,
      sourceIp,
      trigger: 'post_session',
      sessionId: ticket.session_id,
      leaseAlreadyHeld: true,
    }).catch(() => ({ status: 409 as const, message: 'The target password could not be changed.' }))
    if (xrdpRotated.status !== 200) {
      await recoverAccountIfNeeded(pool, config, {
        accountId: ticket.account_id,
        actorId,
        requestId,
        sourceIp,
      }).catch(() => undefined)
    }
  }

  if (finished || !desktop) {
    return
  }

  send(socket, { type: 'desktop', width: desktop.width, height: desktop.height })
  send(socket, { type: 'state', status: 'active' })

  frames = setInterval(() => {
    if (finished || !frameDirty || socket.readyState !== socket.OPEN || socket.bufferedAmount > 2 * 1024 * 1024) {
      return
    }
    frameDirty = false
    sendBitmap(socket, 0, 0, frameWidth, frameHeight, framebuffer)
  }, 120)

  socket.on('message', (data, isBinary) => {
    if (finished || isBinary || socket.bufferedAmount > 8 * 1024 * 1024) {
      finish('OVERLOAD')
      return
    }
    const text = data.toString('utf8')
    if (Buffer.byteLength(text) > MAX_CONTROL_BYTES) {
      socket.close(1009)
      finish('OVERSIZED')
      return
    }
    let parsed: unknown
    try {
      parsed = JSON.parse(text)
    } catch {
      socket.close(1008)
      finish('INVALID_MESSAGE')
      return
    }
    if (disconnectMessageSchema.safeParse(parsed).success) {
      finish('CLIENT_DISCONNECT')
      return
    }
    const pointer = pointerMessageSchema.safeParse(parsed)
    if (pointer.success) {
      bumpIdle()
      desktop?.sendMouseMove(pointer.data.x, pointer.data.y)
      return
    }
    const mouse = mouseMessageSchema.safeParse(parsed)
    if (mouse.success) {
      bumpIdle()
      desktop?.sendMouseButton(mouse.data.button, mouse.data.pressed, mouse.data.x, mouse.data.y)
      void pool.query(`UPDATE sessions SET last_activity_at = NOW() WHERE id = $1`, [ticket.session_id])
      return
    }
    const wheel = wheelMessageSchema.safeParse(parsed)
    if (wheel.success) {
      bumpIdle()
      desktop?.sendWheel(wheel.data.delta, wheel.data.x, wheel.data.y)
      return
    }
    const key = keyMessageSchema.safeParse(parsed)
    if (key.success) {
      bumpIdle()
      const typed = rdpKeyText(keyState, key.data.code, key.data.pressed)
      if (typed) {
        noteSessionInput(pool, ticket.session_id, typed)
      }
      desktop?.sendKey(key.data.code, key.data.pressed)
      void pool.query(`UPDATE sessions SET last_activity_at = NOW() WHERE id = $1`, [ticket.session_id])
      return
    }
    socket.close(1008)
    finish('INVALID_MESSAGE')
  })

  socket.on('close', () => finish('SOCKET_CLOSED'))
}

export function attachSessionGateway(server: Server, pool: Pool, config: AppConfig): void {
  const sockets = new WebSocketServer({ noServer: true })

  server.on('upgrade', (request, socket, head) => {
    const url = new URL(request.url ?? '/', 'http://127.0.0.1')
    if (url.pathname !== '/api/v1/ws/sessions' || request.headers.origin !== config.frontendOrigin) {
      socket.destroy()
      return
    }
    sockets.handleUpgrade(request, socket, head, (webSocket) => {
      void acceptSocket(pool, config, webSocket, request)
    })
  })
}

async function acceptSocket(pool: Pool, config: AppConfig, socket: WebSocket, request: IncomingMessage): Promise<void> {
  const sourceIp = request.socket.remoteAddress ?? null
  const pending: Array<{ data: WebSocket.RawData; isBinary: boolean }> = []
  const queueMessage = (data: WebSocket.RawData, isBinary: boolean) => {
    pending.push({ data, isBinary })
  }
  socket.on('message', queueMessage)

  const session = await loadSession(pool, config, cookieValue(request.headers.cookie, 'pam_session'), {
    rotateCsrf: false,
  })
  socket.off('message', queueMessage)
  if (!session || session.role === 'administrator') {
    socket.close(1008)
    return
  }

  let authenticated = false
  const timer = setTimeout(() => {
    if (!authenticated) {
      socket.close(1008)
    }
  }, AUTH_TIMEOUT_MS)

  const handleAuthMessage = (data: WebSocket.RawData, isBinary: boolean) => {
    if (authenticated) {
      return
    }
    clearTimeout(timer)
    if (isBinary || Buffer.byteLength(data.toString()) > MAX_CONTROL_BYTES) {
      socket.close(1009)
      return
    }
    let parsed: unknown
    try {
      parsed = JSON.parse(data.toString())
    } catch {
      socket.close(1008)
      return
    }
    const auth = authMessageSchema.safeParse(parsed)
    if (!auth.success) {
      socket.close(1008)
      return
    }
    authenticated = true
    socket.off('message', handleAuthMessage)
    void consumeTicket(pool, config, socket, session.id, session.authSessionId, auth.data.sessionId, auth.data.ticket, sourceIp)
  }

  socket.on('message', handleAuthMessage)
  for (const message of pending) {
    handleAuthMessage(message.data, message.isBinary)
  }
}

async function consumeTicket(
  pool: Pool,
  config: AppConfig,
  socket: WebSocket,
  actorId: string,
  authSessionId: string,
  sessionId: string,
  ticket: string,
  sourceIp: string | null,
): Promise<void> {
  const client = await pool.connect()
  let consumed: TicketRow | undefined
  try {
    await client.query('BEGIN')
    const result = await client.query<TicketRow>(
      `UPDATE session_tickets
          SET used_at = NOW()
        WHERE digest = $1
          AND session_id = $2
          AND user_id = $3
          AND auth_session_id = $4
          AND purpose = 'connect'
          AND used_at IS NULL
          AND expires_at > NOW()
        RETURNING session_id`,
      [digestToken(ticket), sessionId, actorId, authSessionId],
    )
    if (!result.rows[0]) {
      await client.query('ROLLBACK')
      send(socket, { type: 'error', code: 'TICKET_INVALID', message: 'The connect ticket is no longer valid.' })
      socket.close(1008)
      return
    }
    const loaded = await client.query<TicketRow>(
      `SELECT sessions.id AS session_id, accounts.id AS account_id, accounts.safe_id, accounts.username,
              target_servers.address, target_servers.port, sessions.protocol, target_servers.host_identity, sessions.lease_id,
              sessions.rotate_after_use,
              ${accountAccessOpenSql} AS access_open,
              credentials.version AS credential_version, credentials.key_id, credentials.ciphertext,
              credentials.nonce, credentials.auth_tag
         FROM sessions
         JOIN accounts ON accounts.id = sessions.account_id
         JOIN target_servers ON target_servers.id = accounts.target_id
         JOIN credentials ON credentials.id = accounts.current_credential_id
        WHERE sessions.id = $1
          AND sessions.status = 'requested'
          AND accounts.status = 'active'
          AND accounts.credential_state = 'verified'
        FOR UPDATE OF sessions`,
      [sessionId],
    )
    consumed = loaded.rows[0]
    if (!consumed) {
      await client.query('ROLLBACK')
      send(socket, { type: 'error', code: 'SESSION_UNAVAILABLE', message: 'The privileged session is no longer available.' })
      socket.close(1008)
      return
    }
    if (!consumed.access_open) {
      await client.query('ROLLBACK')
      await failSession(pool, {
        sessionId,
        accountId: consumed.account_id,
        actorId,
        safeId: consumed.safe_id,
        leaseId: consumed.lease_id,
        reasonCode: 'OUTSIDE_ACCESS_WINDOW',
        requestId: randomUUID(),
        sourceIp,
      })
      send(socket, { type: 'error', code: 'OUTSIDE_ACCESS_WINDOW', message: 'This account can only be used during its allowed hours.' })
      socket.close(1008)
      return
    }
    await client.query(`UPDATE sessions SET status = 'connecting' WHERE id = $1`, [sessionId])
    await client.query('COMMIT')
  } catch {
    await client.query('ROLLBACK')
    socket.close(1011)
    return
  } finally {
    client.release()
  }

  if (!consumed) {
    return
  }
  socket.removeAllListeners('message')
  await handleAuthenticatedSocket(pool, config, socket, consumed, actorId, sourceIp)
}

export async function terminateLiveSession(sessionId: string, terminator: TerminateActor): Promise<boolean> {
  const session = liveSessions.get(sessionId)
  if (!session) {
    return false
  }
  await session.close('ADMIN_TERMINATED', terminator)
  return true
}

export function closeLiveSessions(): void {
  for (const session of liveSessions.values()) {
    void session.close('BACKEND_SHUTDOWN')
  }
}
