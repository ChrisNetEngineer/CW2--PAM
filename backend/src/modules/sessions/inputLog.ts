import type { Pool } from 'pg'

const MAX_TEXT = 4096
const FLUSH_MS = 700

type InputBuffer = {
  text: string
  startedAt: Date
  timer: NodeJS.Timeout | null
}

const buffers = new Map<string, InputBuffer>()

function stripTerminalControls(text: string): string {
  return text
    .replace(/\u0000/g, '')
    .replace(/\u001b\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/\u001b./g, '')
}

function cleanInput(text: string): string {
  return stripTerminalControls(text).slice(0, MAX_TEXT)
}

async function insertInput(pool: Pool, sessionId: string, text: string, occurredAt: Date): Promise<void> {
  const value = cleanInput(text)
  if (!value) {
    return
  }
  await pool.query(
    `INSERT INTO session_input_events (session_id, occurred_at, input_text)
     VALUES ($1, $2, $3)`,
    [sessionId, occurredAt, value],
  )
}

function flushText(pool: Pool, sessionId: string, buffer: InputBuffer, text: string): void {
  const value = cleanInput(text)
  if (!value) {
    return
  }
  const occurredAt = buffer.startedAt
  buffer.startedAt = new Date()
  void insertInput(pool, sessionId, value, occurredAt).catch(() => undefined)
}

export function noteSessionInput(pool: Pool, sessionId: string, chunk: string): void {
  const clean = chunk.replace(/\u0000/g, '')
  if (!clean) {
    return
  }
  let buffer = buffers.get(sessionId)
  if (!buffer) {
    buffer = { text: '', startedAt: new Date(), timer: null }
    buffers.set(sessionId, buffer)
  }
  buffer.text += clean
  if (buffer.timer) {
    clearTimeout(buffer.timer)
    buffer.timer = null
  }

  while (buffer.text.length > 0) {
    const breakAt = buffer.text.search(/[\r\n]/)
    if (breakAt === -1) {
      break
    }
    const line = buffer.text.slice(0, breakAt + 1)
    buffer.text = buffer.text.slice(breakAt + 1)
    flushText(pool, sessionId, buffer, line)
  }

  if (buffer.text.length >= 512) {
    flushText(pool, sessionId, buffer, buffer.text)
    buffer.text = ''
    return
  }

  if (buffer.text) {
    buffer.timer = setTimeout(() => {
      const current = buffers.get(sessionId)
      if (!current?.text) {
        return
      }
      const pending = current.text
      current.text = ''
      current.timer = null
      flushText(pool, sessionId, current, pending)
    }, FLUSH_MS)
  }
}

export function flushSessionInput(pool: Pool, sessionId: string): void {
  const buffer = buffers.get(sessionId)
  buffers.delete(sessionId)
  if (!buffer) {
    return
  }
  if (buffer.timer) {
    clearTimeout(buffer.timer)
  }
  if (buffer.text) {
    flushText(pool, sessionId, buffer, buffer.text)
  }
}

const shiftedDigits: Record<string, string> = {
  '0': ')',
  '1': '!',
  '2': '@',
  '3': '#',
  '4': '$',
  '5': '%',
  '6': '^',
  '7': '&',
  '8': '*',
  '9': '(',
}

const shiftedPunctuation: Record<string, string> = {
  Minus: '_',
  Equal: '+',
  BracketLeft: '{',
  BracketRight: '}',
  Backslash: '|',
  Semicolon: ':',
  Quote: '"',
  Comma: '<',
  Period: '>',
  Slash: '?',
  Backquote: '~',
}

const punctuation: Record<string, string> = {
  Minus: '-',
  Equal: '=',
  BracketLeft: '[',
  BracketRight: ']',
  Backslash: '\\',
  Semicolon: ';',
  Quote: "'",
  Comma: ',',
  Period: '.',
  Slash: '/',
  Backquote: '`',
}

export type KeyState = {
  shift: boolean
}

export function rdpKeyText(state: KeyState, code: string, pressed: boolean): string | null {
  if (code === 'ShiftLeft' || code === 'ShiftRight') {
    state.shift = pressed
    return null
  }
  if (!pressed) {
    return null
  }
  if (code === 'Enter' || code === 'NumpadEnter') {
    return '\n'
  }
  if (code === 'Backspace') {
    return '\b'
  }
  if (code === 'Tab') {
    return '\t'
  }
  if (code === 'Space') {
    return ' '
  }
  if (/^Key[A-Z]$/.test(code)) {
    const letter = code.slice(3)
    return state.shift ? letter : letter.toLowerCase()
  }
  if (/^Digit[0-9]$/.test(code)) {
    const digit = code.slice(5)
    return state.shift ? shiftedDigits[digit] ?? digit : digit
  }
  if (punctuation[code]) {
    return state.shift ? shiftedPunctuation[code] ?? punctuation[code] : punctuation[code]
  }
  return null
}

export type SessionInputEvent = {
  occurredAt: string
  text: string
  submitted: boolean
}

function readable(text: string): string {
  return stripTerminalControls(text).replace(/\r\n/g, '\n').replace(/\r/g, '\n')
}

export function activityFromInput(
  rows: { occurred_at: Date; input_text: string }[],
): SessionInputEvent[] {
  const items: SessionInputEvent[] = []
  let line = ''
  let startedAt: Date | null = null

  const push = (at: Date, text: string, submitted: boolean) => {
    if (!text) {
      return
    }
    items.push({
      occurredAt: at.toISOString(),
      text,
      submitted,
    })
  }

  for (const row of rows) {
    for (const character of readable(row.input_text)) {
      if (character === '\n') {
        push(row.occurred_at, line, true)
        line = ''
        startedAt = null
        continue
      }
      if (character === '\b' || character === '\u007f') {
        line = line.slice(0, -1)
        if (!line) {
          startedAt = null
        }
        continue
      }
      if (!startedAt) {
        startedAt = row.occurred_at
      }
      line += character
    }
  }

  if (line && startedAt) {
    push(startedAt, line, false)
  }

  return items
}

export async function listSessionInput(
  pool: Pool,
  sessionId: string,
): Promise<{ found: boolean; items: SessionInputEvent[] }> {
  const session = await pool.query(`SELECT id FROM sessions WHERE id = $1`, [sessionId])
  if (!session.rows[0]) {
    return { found: false, items: [] }
  }
  const result = await pool.query<{ occurred_at: Date; input_text: string }>(
    `SELECT occurred_at, input_text
       FROM session_input_events
      WHERE session_id = $1
      ORDER BY occurred_at ASC, id ASC
      LIMIT 2000`,
    [sessionId],
  )
  return {
    found: true,
    items: activityFromInput(result.rows),
  }
}
