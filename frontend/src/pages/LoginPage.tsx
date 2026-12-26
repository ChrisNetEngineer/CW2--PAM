import { type FormEvent, useEffect, useState } from 'react'
import { Navigate, useNavigate } from 'react-router'
import QRCode from 'qrcode'
import { useAuth } from '@/features/auth/AuthProvider'
import { confirmMfaSetup, login, recoverMfa, verifyMfaCode } from '@/lib/auth'

type Step = 'password' | 'setup' | 'code' | 'recovery' | 'codes'

function AuthenticatorQr({ uri }: { uri: string }) {
  const [src, setSrc] = useState<string | null>(null)

  useEffect(() => {
    let active = true
    void QRCode.toDataURL(uri, { margin: 1, width: 220, errorCorrectionLevel: 'M' }).then((url) => {
      if (active) {
        setSrc(url)
      }
    })
    return () => {
      active = false
    }
  }, [uri])

  if (!src) {
    return <p className="text-sm text-muted">Preparing the QR code...</p>
  }

  return <img src={src} alt="Authenticator setup QR code" className="h-52 w-52 rounded-xl border border-line bg-white p-2" />
}

export function LoginPage() {
  const navigate = useNavigate()
  const { user, loading, refresh } = useAuth()
  const [step, setStep] = useState<Step>('password')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [challenge, setChallenge] = useState('')
  const [otpauthUri, setOtpauthUri] = useState('')
  const [secret, setSecret] = useState('')
  const [code, setCode] = useState('')
  const [recoveryCode, setRecoveryCode] = useState('')
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([])
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    document.title = 'Sign in'
  }, [])

  if (loading) {
    return <p className="text-lg text-muted">Checking your session...</p>
  }

  if (user && step !== 'codes') {
    return <Navigate to={user.role === 'administrator' ? '/dashboard' : '/accounts'} replace />
  }

  async function finishSignIn() {
    const signedIn = await refresh()
    await navigate(signedIn?.role === 'administrator' ? '/dashboard' : '/accounts')
  }

  async function handlePassword(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setError(null)

    const trimmedUsername = username.trim()
    if (!trimmedUsername || !password) {
      setError('Enter your username and password.')
      return
    }

    setSubmitting(true)
    try {
      const result = await login(trimmedUsername, password)
      setPassword('')
      if (result.status === 'error') {
        setError(result.message)
        return
      }
      setChallenge(result.challenge)
      if (result.status === 'mfa_setup') {
        setOtpauthUri(result.otpauthUri)
        setSecret(result.secret)
        setStep('setup')
        return
      }
      setStep('code')
    } catch {
      setError('Sign-in is currently unavailable. Try again later.')
    } finally {
      setSubmitting(false)
    }
  }

  async function handleCode(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setError(null)
    const trimmed = code.trim()
    if (!/^\d{6}$/.test(trimmed)) {
      setError('Enter the 6-digit code from Microsoft Authenticator.')
      return
    }

    setSubmitting(true)
    try {
      const result = step === 'setup' ? await confirmMfaSetup(challenge, trimmed) : await verifyMfaCode(challenge, trimmed)
      setCode('')
      if (result.status === 'error') {
        setError(result.message)
        return
      }
      if (result.recoveryCodes && result.recoveryCodes.length > 0) {
        setRecoveryCodes(result.recoveryCodes)
        setStep('codes')
        return
      }
      await finishSignIn()
    } catch {
      setError('Sign-in is currently unavailable. Try again later.')
    } finally {
      setSubmitting(false)
    }
  }

  async function handleRecovery(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setError(null)
    const trimmed = recoveryCode.trim()
    if (trimmed.length < 8) {
      setError('Enter a recovery code.')
      return
    }

    setSubmitting(true)
    try {
      const result = await recoverMfa(challenge, trimmed)
      setRecoveryCode('')
      if (result.status === 'error') {
        setError(result.message)
        return
      }
      await finishSignIn()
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
        {step === 'password'
          ? 'Use your individual account. Shared logins are not permitted.'
          : step === 'setup'
            ? 'Scan this QR code with Microsoft Authenticator, then enter the 6-digit code.'
            : step === 'codes'
              ? 'Save these recovery codes now. Each code can be used once if you lose the authenticator.'
              : step === 'recovery'
                ? 'Enter one unused recovery code.'
                : 'Enter the 6-digit code from Microsoft Authenticator.'}
      </p>

      {step === 'password' ? (
        <form className="mt-8 space-y-5" onSubmit={handlePassword} noValidate>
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
      ) : null}

      {step === 'setup' || step === 'code' ? (
        <form className="mt-8 space-y-5" onSubmit={handleCode} noValidate>
          {step === 'setup' ? (
            <div className="space-y-4">
              <AuthenticatorQr uri={otpauthUri} />
              <div>
                <label htmlFor="manual-secret" className="block text-sm font-medium text-ink">
                  Manual setup key
                </label>
                <input
                  id="manual-secret"
                  readOnly
                  value={secret}
                  className="mt-2 w-full rounded-xl border border-line bg-slate-50 px-4 py-3 font-mono text-sm text-ink"
                />
              </div>
            </div>
          ) : null}

          <div>
            <label htmlFor="mfa-code" className="block text-sm font-medium text-ink">
              Authenticator code
            </label>
            <input
              id="mfa-code"
              name="mfa-code"
              type="text"
              inputMode="numeric"
              autoComplete="one-time-code"
              value={code}
              onChange={(event) => setCode(event.target.value)}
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
            {submitting ? 'Checking...' : step === 'setup' ? 'Confirm authenticator' : 'Verify code'}
          </button>

          {step === 'code' ? (
            <button
              type="button"
              className="w-full text-sm font-medium text-brand hover:underline"
              onClick={() => {
                setError(null)
                setStep('recovery')
              }}
            >
              Use a recovery code
            </button>
          ) : null}
        </form>
      ) : null}

      {step === 'recovery' ? (
        <form className="mt-8 space-y-5" onSubmit={handleRecovery} noValidate>
          <div>
            <label htmlFor="recovery-code" className="block text-sm font-medium text-ink">
              Recovery code
            </label>
            <input
              id="recovery-code"
              name="recovery-code"
              type="text"
              autoComplete="off"
              spellCheck={false}
              value={recoveryCode}
              onChange={(event) => setRecoveryCode(event.target.value)}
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
            {submitting ? 'Checking...' : 'Use recovery code'}
          </button>
          <button
            type="button"
            className="w-full text-sm font-medium text-brand hover:underline"
            onClick={() => {
              setError(null)
              setStep('code')
            }}
          >
            Use an authenticator code
          </button>
        </form>
      ) : null}

      {step === 'codes' ? (
        <div className="mt-8 space-y-5">
          <ul className="grid grid-cols-2 gap-2 rounded-xl border border-line bg-slate-50 p-4 font-mono text-sm">
            {recoveryCodes.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
          <button
            type="button"
            className="inline-flex w-full items-center justify-center rounded-xl bg-brand px-4 py-3 text-base font-medium text-white hover:bg-brand-strong focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand"
            onClick={() => {
              void finishSignIn()
            }}
          >
            I saved these codes
          </button>
        </div>
      ) : null}
    </section>
  )
}
