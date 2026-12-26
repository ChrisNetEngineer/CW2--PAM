const GENERIC_FAILURE = 'Unable to sign in. Check your details and try again.'
const UNAVAILABLE = 'Sign-in is currently unavailable. Try again later.'
const LOGOUT_UNAVAILABLE = 'Sign-out is currently unavailable. Try again later.'

function apiBaseUrl(): string {
  return import.meta.env.VITE_API_BASE_URL?.replace(/\/$/, '') ?? ''
}

export type LoginResult =
  | { status: 'mfa_setup'; challenge: string; otpauthUri: string; secret: string }
  | { status: 'mfa_required'; challenge: string }
  | { status: 'error'; message: string }

export type MfaSessionResult =
  | { status: 'signed_in'; recoveryCodes?: string[] }
  | { status: 'error'; message: string }

async function readJson(response: Response): Promise<unknown> {
  const contentType = response.headers.get('content-type') ?? ''
  if (!contentType.includes('application/json')) {
    return null
  }
  return response.json()
}

function failureMessage(status: number): string {
  if (status === 401 || status === 400) {
    return GENERIC_FAILURE
  }
  if (status === 429) {
    return 'Too many sign-in attempts. Try again later.'
  }
  return UNAVAILABLE
}

export async function login(username: string, password: string): Promise<LoginResult> {
  const response = await fetch(`${apiBaseUrl()}/api/v1/auth/login`, {
    method: 'POST',
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify({ username, password }),
  })

  const body = (await readJson(response)) as {
    data?: { status?: string; challenge?: string; otpauthUri?: string; secret?: string }
  } | null

  if (!response.ok || !body?.data?.challenge || !body.data.status) {
    return { status: 'error', message: failureMessage(response.status) }
  }

  if (body.data.status === 'mfa_setup' && body.data.otpauthUri && body.data.secret) {
    return {
      status: 'mfa_setup',
      challenge: body.data.challenge,
      otpauthUri: body.data.otpauthUri,
      secret: body.data.secret,
    }
  }

  if (body.data.status === 'mfa_required') {
    return { status: 'mfa_required', challenge: body.data.challenge }
  }

  return { status: 'error', message: UNAVAILABLE }
}

async function completeMfa(path: string, payload: Record<string, string>): Promise<MfaSessionResult> {
  const response = await fetch(`${apiBaseUrl()}${path}`, {
    method: 'POST',
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify(payload),
  })

  const body = (await readJson(response)) as { data?: { recoveryCodes?: string[] } } | null
  if (!response.ok) {
    return { status: 'error', message: failureMessage(response.status) }
  }

  const recoveryCodes = body?.data?.recoveryCodes
  return recoveryCodes ? { status: 'signed_in', recoveryCodes } : { status: 'signed_in' }
}

export async function confirmMfaSetup(challenge: string, code: string): Promise<MfaSessionResult> {
  return completeMfa('/api/v1/auth/mfa/confirm', { challenge, code })
}

export async function verifyMfaCode(challenge: string, code: string): Promise<MfaSessionResult> {
  return completeMfa('/api/v1/auth/mfa/verify', { challenge, code })
}

export async function recoverMfa(challenge: string, recoveryCode: string): Promise<MfaSessionResult> {
  return completeMfa('/api/v1/auth/mfa/recover', { challenge, recoveryCode })
}

export async function logout(csrfToken: string): Promise<string | null> {
  const response = await fetch(`${apiBaseUrl()}/api/v1/auth/logout`, {
    method: 'POST',
    credentials: 'include',
    headers: {
      Accept: 'application/json',
      'X-CSRF-Token': csrfToken,
    },
  })

  if (response.status === 204 || response.status === 401) {
    return null
  }

  return LOGOUT_UNAVAILABLE
}
