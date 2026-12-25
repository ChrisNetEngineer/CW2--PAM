import { type FormEvent, useEffect, useState } from 'react'
import { RefreshButton } from '@/components/RefreshButton'
import { useAuth } from '@/features/auth/AuthProvider'
import { fetchPasswordPolicy, savePasswordPolicy, type PasswordPolicy } from '@/lib/api'

const emptyPolicy: PasswordPolicy = {
  rotationIntervalDays: 30,
  minLength: 24,
  requireUpper: true,
  requireLower: true,
  requireDigit: true,
  requireSymbol: true,
  symbols: '-_',
  excludeAmbiguous: true,
}

function Toggle({
  label,
  checked,
  onChange,
}: {
  label: string
  checked: boolean
  onChange: (checked: boolean) => void
}) {
  return (
    <label className="flex items-center gap-2 text-sm text-ink">
      <input type="checkbox" checked={checked} onChange={(event) => onChange(event.target.checked)} />
      {label}
    </label>
  )
}

export function PasswordPolicyPage() {
  const { user } = useAuth()
  const [policy, setPolicy] = useState<PasswordPolicy>(emptyPolicy)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [saving, setSaving] = useState(false)

  async function reload() {
    const next = await fetchPasswordPolicy()
    setPolicy(next)
  }

  useEffect(() => {
    document.title = 'Password policy'
  }, [])

  useEffect(() => {
    setLoading(true)
    reload()
      .catch((caught: unknown) => {
        setError(caught instanceof Error ? caught.message : 'Unable to load the password policy.')
      })
      .finally(() => {
        setLoading(false)
      })
  }, [])

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!user) {
      return
    }
    setSaving(true)
    setError(null)
    setNotice(null)
    try {
      const saved = await savePasswordPolicy(user.csrfToken, policy)
      setPolicy(saved.policy)
      setNotice(saved.message)
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to save the password policy.')
    } finally {
      setSaving(false)
    }
  }

  return (
    <section className="w-full">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="text-base font-medium text-brand">Administration</p>
          <h2 className="mt-2 text-4xl font-semibold tracking-tight">Password policy</h2>
          <p className="mt-3 text-lg text-muted">
            These rules apply to Debian SSH and Debian XRDP privileged accounts. User login passwords stay separate.
          </p>
        </div>
        <RefreshButton
          refreshing={refreshing}
          onRefresh={() => {
            setRefreshing(true)
            setError(null)
            void reload()
              .catch((caught: unknown) => {
                setError(caught instanceof Error ? caught.message : 'Unable to load the password policy.')
              })
              .finally(() => {
                setRefreshing(false)
              })
          }}
        />
      </div>

      {error ? (
        <p role="alert" className="mt-4 text-sm text-ink">
          {error}
        </p>
      ) : null}
      {notice ? <p className="mt-4 text-sm text-ink">{notice}</p> : null}

      <form onSubmit={(event) => void handleSubmit(event)} className="mt-6 grid gap-4 lg:grid-cols-2">
        <fieldset className="rounded-xl border border-line bg-panel p-5 shadow-sm">
          <legend className="px-1 text-sm font-medium text-ink">Rotation</legend>
          <label className="mt-3 block text-sm text-ink">
            Rotate every
            <span className="mt-1 flex items-center gap-2">
              <input
                type="number"
                min={1}
                max={365}
                value={policy.rotationIntervalDays}
                onChange={(event) =>
                  setPolicy((current) => ({ ...current, rotationIntervalDays: Number(event.target.value) }))
                }
                className="w-24 rounded-md border border-line px-3 py-2 text-sm"
              />
              days
            </span>
          </label>
        </fieldset>

        <fieldset className="rounded-xl border border-line bg-panel p-5 shadow-sm">
          <legend className="px-1 text-sm font-medium text-ink">Complexity</legend>
          <label className="mt-3 block text-sm text-ink">
            Password length
            <input
              type="number"
              min={12}
              max={64}
              value={policy.minLength}
              onChange={(event) => setPolicy((current) => ({ ...current, minLength: Number(event.target.value) }))}
              className="mt-1 block w-24 rounded-md border border-line px-3 py-2 text-sm"
            />
          </label>
          <div className="mt-4 flex flex-col gap-2">
            <Toggle
              label="Require uppercase"
              checked={policy.requireUpper}
              onChange={(requireUpper) => setPolicy((current) => ({ ...current, requireUpper }))}
            />
            <Toggle
              label="Require lowercase"
              checked={policy.requireLower}
              onChange={(requireLower) => setPolicy((current) => ({ ...current, requireLower }))}
            />
            <Toggle
              label="Require a digit"
              checked={policy.requireDigit}
              onChange={(requireDigit) => setPolicy((current) => ({ ...current, requireDigit }))}
            />
            <Toggle
              label="Require a symbol"
              checked={policy.requireSymbol}
              onChange={(requireSymbol) => setPolicy((current) => ({ ...current, requireSymbol }))}
            />
            <Toggle
              label="Exclude ambiguous characters I, O, l, 0, and 1"
              checked={policy.excludeAmbiguous}
              onChange={(excludeAmbiguous) => setPolicy((current) => ({ ...current, excludeAmbiguous }))}
            />
          </div>
          <label className="mt-4 block text-sm text-ink">
            Allowed symbols
            <input
              value={policy.symbols}
              onChange={(event) => setPolicy((current) => ({ ...current, symbols: event.target.value }))}
              className="mt-1 block w-full rounded-md border border-line px-3 py-2 text-sm"
            />
          </label>
          <p className="mt-2 text-xs text-muted">Symbols may include -_!@#$%^&*</p>
        </fieldset>

        <div className="lg:col-span-2">
          <button
            type="submit"
            disabled={saving || loading}
            className="rounded-md bg-brand px-4 py-2 text-sm font-medium text-white hover:bg-brand-strong disabled:opacity-70"
          >
            {saving ? 'Saving...' : 'Save policy'}
          </button>
        </div>
      </form>
    </section>
  )
}
