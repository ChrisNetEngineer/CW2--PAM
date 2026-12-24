const GENERIC_FAILURE = 'Unable to sign in. Check your details and try again.'
const UNAVAILABLE = 'Sign-in is currently unavailable. Try again later.'
const LOGOUT_UNAVAILABLE = 'Sign-out is currently unavailable. Try again later.'

function apiBaseUrl(): string {
  return import.meta.env.VITE_API_BASE_URL?.replace(/\/$/, '') ?? ''
}

export async function login(username: string, password: string): Promise<string | null> {
  const response = await fetch(`${apiBaseUrl()}/api/v1/auth/login`, {
    method: 'POST',
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify({ username, password }),
  })

  const contentType = response.headers.get('content-type') ?? ''
  if (!contentType.includes('application/json')) {
    return UNAVAILABLE
  }

  if (response.ok) {
    return null
  }

  if (response.status === 401 || response.status === 400) {
    return GENERIC_FAILURE
  }

  if (response.status === 429) {
    return 'Too many sign-in attempts. Try again later.'
  }

  return UNAVAILABLE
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
