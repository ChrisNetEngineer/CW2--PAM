import { type FormEvent, useEffect, useState } from 'react'
import { Navigate, useNavigate } from 'react-router'
import { useAuth } from '@/features/auth/AuthProvider'
import { login } from '@/lib/auth'

export function LoginPage() {
  const navigate = useNavigate()
  const { user, loading, refresh } = useAuth()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    document.title = 'Sign in'
  }, [])

  if (loading) {
    return <p className="text-lg text-muted">Checking your session...</p>
  }

  if (user) {
    return <Navigate to={user.role === 'administrator' ? '/dashboard' : '/accounts'} replace />
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setError(null)

    const trimmedUsername = username.trim()
    if (!trimmedUsername || !password) {
      setError('Enter your username and password.')
      return
    }

    setSubmitting(true)
    try {
      const message = await login(trimmedUsername, password)
      setPassword('')
      if (message) {
        setError(message)
        return
      }
      const signedIn = await refresh()
      await navigate(signedIn?.role === 'administrator' ? '/dashboard' : '/accounts')
    } catch {
      setError('Sign-in is currently unavailable. Try again later.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <section className="w-full max-w-md rounded-2xl border border-line bg-white p-6 sm:p-8">
      <p className="text-sm font-medium text-brand">Account access</p>
      <h2 className="mt-2 text-3xl font-semibold tracking-tight">Sign in</h2>
      <p className="mt-3 text-base leading-7 text-muted">
        Use your individual account. Shared logins are not permitted.
      </p>

      <form className="mt-8 space-y-5" onSubmit={handleSubmit} noValidate>
        <div>
          <label htmlFor="username" className="block text-sm font-medium text-ink">
            Username
          </label>
          <input
            id="username"
            name="username"
            type="text"
            autoComplete="username"
            autoCapitalize="none"
            spellCheck={false}
            value={username}
            onChange={(event) => setUsername(event.target.value)}
            className="mt-2 w-full rounded-xl border border-line bg-white px-4 py-3 text-base text-ink outline-none focus-visible:border-brand focus-visible:ring-2 focus-visible:ring-brand/20"
          />
        </div>

        <div>
          <label htmlFor="password" className="block text-sm font-medium text-ink">
            Password
          </label>
          <input
            id="password"
            name="password"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            className="mt-2 w-full rounded-xl border border-line bg-white px-4 py-3 text-base text-ink outline-none focus-visible:border-brand focus-visible:ring-2 focus-visible:ring-brand/20"
          />
        </div>

        {error ? (
          <p role="alert" className="rounded-xl border border-line bg-slate-50 px-4 py-3 text-sm text-ink">
            {error}
          </p>
        ) : null}

        <button
          type="submit"
          disabled={submitting}
          className="inline-flex w-full items-center justify-center rounded-xl bg-brand px-4 py-3 text-base font-medium text-white hover:bg-brand-strong focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand disabled:cursor-not-allowed disabled:opacity-70"
        >
          {submitting ? 'Signing in...' : 'Login'}
        </button>
      </form>
    </section>
  )
}
