type AttemptWindow = {
  count: number
  resetAt: number
}

const windows = new Map<string, AttemptWindow>()

export function consumeRateLimit(key: string, limit: number, windowMs: number): boolean {
  const now = Date.now()
  const current = windows.get(key)

  if (!current || current.resetAt <= now) {
    windows.set(key, { count: 1, resetAt: now + windowMs })
    return true
  }

  if (current.count >= limit) {
    return false
  }

  current.count += 1
  return true
}
