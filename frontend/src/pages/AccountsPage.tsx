import { type FormEvent, useEffect, useState } from 'react'
import { useNavigate } from 'react-router'
import { ActionMenu } from '@/components/ActionMenu'
import { RefreshButton } from '@/components/RefreshButton'
import { useAuth } from '@/features/auth/AuthProvider'
import {
  createAccount,
  deleteAccount,
  fetchAccountSafes,
  fetchAccountTargets,
  fetchAccounts,
  reconcileAccount,
  requestSession,
  revealAccount,
  rotateAccount,
  updateAccount,
  updateAccountAccess,
  verifyAccount,
  type AssignableSafe,
  type AssignableTarget,
  type ManagedAccount,
} from '@/lib/api'

function statusLabel(status: ManagedAccount['status']): string {
  if (status === 'active') {
    return 'Active'
  }
  if (status === 'disabled') {
    return 'Disabled'
  }
  if (status === 'quarantined') {
    return 'Quarantined'
  }
  return 'Archived'
}

function credentialLabel(state: ManagedAccount['credentialState']): string {
  if (state === 'verified') {
    return 'Verified'
  }
  if (state === 'rotation_pending') {
    return 'Rotation pending'
  }
  if (state === 'unknown') {
    return 'Unknown'
  }
  return 'Unverified'
}

function accessHoursLabel(account: ManagedAccount): string {
  if (!account.accessStart || !account.accessEnd) {
    return 'Any time'
  }
  return `${account.accessStart}–${account.accessEnd}`
}

export function AccountsPage() {
  const { user } = useAuth()
  const navigate = useNavigate()
  const administrator = user?.role === 'administrator'
  const [accounts, setAccounts] = useState<ManagedAccount[]>([])
  const [safes, setSafes] = useState<AssignableSafe[]>([])
  const [targets, setTargets] = useState<AssignableTarget[]>([])
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(5)
  const [total, setTotal] = useState(0)
  const [tab, setTab] = useState<'view' | 'add' | 'archived'>('view')
  const [safeId, setSafeId] = useState('')
  const [targetId, setTargetId] = useState('')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [reconcileAccountChecked, setReconcileAccountChecked] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [verifyingId, setVerifyingId] = useState<string | null>(null)
  const [rotatingId, setRotatingId] = useState<string | null>(null)
  const [reconcilingId, setReconcilingId] = useState<string | null>(null)
  const [revealingId, setRevealingId] = useState<string | null>(null)
  const [revealed, setRevealed] = useState<{ username: string; targetName: string; password: string } | null>(null)
  const [connectingId, setConnectingId] = useState<string | null>(null)
  const [accessAccount, setAccessAccount] = useState<ManagedAccount | null>(null)
  const [accessStart, setAccessStart] = useState('')
  const [accessEnd, setAccessEnd] = useState('')
  const [savingAccess, setSavingAccess] = useState(false)

  const pageCount = Math.max(1, Math.ceil(total / pageSize))

  async function loadTargets(nextSafeId: string) {
    if (!nextSafeId) {
      setTargets([])
      setTargetId('')
      return
    }
    const nextTargets = await fetchAccountTargets(nextSafeId)
    setTargets(nextTargets)
    setTargetId((current) => {
      if (nextTargets.some((target) => target.id === current)) {
        return current
      }
      return nextTargets[0]?.id ?? ''
    })
  }

  async function reload(nextPage = page) {
    const nextAccounts = await fetchAccounts(nextPage, tab === 'archived')
    setAccounts(nextAccounts.items)
    setPage(nextAccounts.page)
    setPageSize(nextAccounts.pageSize)
    setTotal(nextAccounts.total)

    if (!administrator) {
      return
    }

    const nextSafes = await fetchAccountSafes()
    setSafes(nextSafes)
    const selectedSafe = nextSafes.some((safe) => safe.id === safeId) ? safeId : (nextSafes[0]?.id ?? '')
    setSafeId(selectedSafe)
    await loadTargets(selectedSafe)
  }

  function canStartSession(account: ManagedAccount): boolean {
    return (
      !administrator &&
      Boolean(account.canConnect) &&
      (account.protocol === 'SSH' || account.protocol === 'RDP') &&
      account.status === 'active' &&
      account.credentialState === 'verified' &&
      account.accessOpen
    )
  }

  useEffect(() => {
    document.title = 'Accounts'
  }, [])

  useEffect(() => {
    if (tab === 'add') {
      setLoading(false)
      return
    }
    setLoading(true)
    reload(1)
      .catch((caught: unknown) => {
        setError(caught instanceof Error ? caught.message : 'Unable to load accounts.')
      })
      .finally(() => {
        setLoading(false)
      })
  }, [tab])

  async function handleSafeChange(nextSafeId: string) {
    setSafeId(nextSafeId)
    setError(null)
    try {
      await loadTargets(nextSafeId)
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to load targets.')
    }
  }

  async function handleCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!user) {
      return
    }

    const nextUsername = username.trim()
    if (!safeId || !targetId || !nextUsername || !password) {
      setError('Enter the safe, target, username, and password.')
      return
    }
    if (!/^[a-z_][a-z0-9._-]{0,127}$/i.test(nextUsername)) {
      setError('Username must start with a letter or underscore and use only letters, numbers, dots, underscores, or hyphens.')
      return
    }
    const selectedTarget = targets.find((target) => target.id === targetId)
    if (reconcileAccountChecked && selectedTarget?.protocol !== 'SSH') {
      setError('A reconciliation account must use a Debian SSH target.')
      return
    }

    setError(null)
    setSaving(true)
    try {
      await createAccount(user.csrfToken, {
        safeId,
        targetId,
        username: nextUsername,
        password,
        purpose: reconcileAccountChecked ? 'reconcile' : 'managed',
      })
      setUsername('')
      setPassword('')
      setReconcileAccountChecked(false)
      await reload(1)
      setTab('view')
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to enrol the account.')
    } finally {
      setSaving(false)
    }
  }

  async function handleVerify(account: ManagedAccount) {
    if (!user) {
      return
    }
    setError(null)
    setNotice(null)
    setVerifyingId(account.id)
    try {
      const verified = await verifyAccount(user.csrfToken, account.id)
      setNotice(verified.message)
      await reload()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to verify the account.')
    } finally {
      setVerifyingId(null)
    }
  }

  function hidePassword() {
    setRevealed(null)
  }

  async function handleReveal(account: ManagedAccount) {
    if (!user) {
      return
    }
    setError(null)
    setNotice(null)
    setRevealingId(account.id)
    try {
      const revealedPassword = await revealAccount(user.csrfToken, account.id)
      setRevealed({
        username: account.username,
        targetName: account.targetName,
        password: revealedPassword,
      })
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to show the password.')
    } finally {
      setRevealingId(null)
    }
  }

  async function handleReconcile(account: ManagedAccount) {
    if (!user) {
      return
    }
    if (
      !window.confirm(
        `Reconcile ${account.username}? The reconciliation account will reset the password through sudo. The new password will be stored and will not be shown.`,
      )
    ) {
      return
    }
    setError(null)
    setNotice(null)
    setReconcilingId(account.id)
    try {
      const reconciled = await reconcileAccount(user.csrfToken, account.id)
      setNotice(reconciled.message)
      await reload()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to reconcile the account.')
      await reload().catch(() => undefined)
    } finally {
      setReconcilingId(null)
    }
  }

  async function handleRotate(account: ManagedAccount) {
    if (!user) {
      return
    }
    if (
      !window.confirm(
        `Change the password for ${account.username}? A new random password will be stored. Accounts that share this username on the same server will be updated together.`,
      )
    ) {
      return
    }
    setError(null)
    setNotice(null)
    setRotatingId(account.id)
    try {
      const rotated = await rotateAccount(user.csrfToken, account.id)
      setNotice(rotated.message)
      await reload()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to change the account password.')
      await reload().catch(() => undefined)
    } finally {
      setRotatingId(null)
    }
  }

  async function handleConnect(account: ManagedAccount) {
    if (!user) {
      return
    }
    setError(null)
    setNotice(null)
    setConnectingId(account.id)
    try {
      const requested = await requestSession(user.csrfToken, account.id)
      await navigate(`/session?id=${encodeURIComponent(requested.sessionId)}`, {
        state: { ticket: requested.ticket },
      })
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to start the session.')
      await reload().catch(() => undefined)
    } finally {
      setConnectingId(null)
    }
  }

  async function handleDelete(account: ManagedAccount) {
    if (!user) {
      return
    }
    if (!window.confirm(`Delete ${account.username}? This cannot be undone.`)) {
      return
    }
    setError(null)
    try {
      await deleteAccount(user.csrfToken, account.id)
      const nextPage = accounts.length === 1 && page > 1 ? page - 1 : page
      await reload(nextPage)
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to delete the account.')
    }
  }

  function openAccessHours(account: ManagedAccount) {
    setAccessAccount(account)
    setAccessStart(account.accessStart ?? '')
    setAccessEnd(account.accessEnd ?? '')
    setError(null)
  }

  function closeAccessHours() {
    if (savingAccess) {
      return
    }
    setAccessAccount(null)
    setAccessStart('')
    setAccessEnd('')
  }

  async function handleAccessHours(clear: boolean) {
    if (!user || !accessAccount) {
      return
    }
    if (!clear && (!accessStart || !accessEnd)) {
      setError('Choose a start time and an end time, or clear both.')
      return
    }
    setError(null)
    setNotice(null)
    setSavingAccess(true)
    try {
      const updated = await updateAccountAccess(
        user.csrfToken,
        accessAccount.id,
        clear ? null : accessStart,
        clear ? null : accessEnd,
      )
      setNotice(updated.message)
      setAccessAccount(null)
      setAccessStart('')
      setAccessEnd('')
      await reload()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to update the access hours.')
    } finally {
      setSavingAccess(false)
    }
  }

  async function handleStatusChange(account: ManagedAccount, status: 'active' | 'disabled' | 'archived') {
    if (!user) {
      return
    }
    if (status === 'archived' && !window.confirm(`Archive ${account.username}? The account will move to Archived.`)) {
      return
    }
    setError(null)
    setNotice(null)
    try {
      await updateAccount(user.csrfToken, account.id, status)
      const nextPage = (status === 'archived' || account.status === 'archived') && accounts.length === 1 && page > 1 ? page - 1 : page
      await reload(nextPage)
      if (account.status === 'archived' && status === 'active') {
        setNotice('The account was restored.')
      }
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to update the account.')
    }
  }

  return (
    <section className={`w-full ${administrator ? '' : 'mx-auto max-w-3xl'}`}>
      <div>
        <p className="text-sm font-medium text-brand">{administrator ? 'Administration' : 'Remote access'}</p>
        <h2 className="mt-2 text-3xl font-semibold tracking-tight sm:text-4xl">
          {administrator ? 'Accounts' : 'Connect'}
        </h2>
        <p className="mt-3 text-base text-muted sm:text-lg">
          {administrator
            ? 'Privileged accounts belong to a safe and a registered target. The password is stored encrypted and follows the password policy.'
            : 'Choose a verified account and connect. Show password appears only when you have that permission.'}
        </p>
      </div>

      <div className={`mt-6 flex flex-wrap items-center gap-3 ${administrator ? 'justify-between' : 'justify-end'}`}>
        {administrator ? (
          <div role="tablist" aria-label="Account management" className="flex gap-2">
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'view'}
              onClick={() => setTab('view')}
              className={`rounded-md px-4 py-2 text-sm font-medium ${
                tab === 'view' ? 'bg-brand text-white' : 'border border-line bg-panel text-ink hover:bg-slate-100'
              }`}
            >
              View accounts
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'add'}
              onClick={() => setTab('add')}
              className={`rounded-md px-4 py-2 text-sm font-medium ${
                tab === 'add' ? 'bg-brand text-white' : 'border border-line bg-panel text-ink hover:bg-slate-100'
              }`}
            >
              Add account
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'archived'}
              onClick={() => setTab('archived')}
              className={`rounded-md px-4 py-2 text-sm font-medium ${
                tab === 'archived' ? 'bg-brand text-white' : 'border border-line bg-panel text-ink hover:bg-slate-100'
              }`}
            >
              Archived
            </button>
          </div>
        ) : null}
        <RefreshButton
          refreshing={refreshing}
          onRefresh={() => {
            setRefreshing(true)
            setError(null)
            void reload()
              .catch((caught: unknown) => {
                setError(caught instanceof Error ? caught.message : 'Unable to load accounts.')
              })
              .finally(() => {
                setRefreshing(false)
              })
          }}
        />
      </div>

      {error ? (
        <p role="alert" className="mt-6 rounded-md border border-line bg-panel px-4 py-3 text-base">
          {error}
        </p>
      ) : null}

      {notice ? (
        <p className="mt-6 rounded-md border border-line bg-panel px-4 py-3 text-base">
          {notice}
        </p>
      ) : null}

      {administrator && tab === 'add' ? (
        <form className="mt-6 rounded-xl border border-line bg-panel p-6 shadow-sm" onSubmit={handleCreate}>
          <h3 className="text-xl font-semibold">Add account</h3>
          <div className="mt-5 grid gap-4 md:grid-cols-2">
            <label className="block text-sm font-medium">
              Safe
              <select
                value={safeId}
                onChange={(event) => {
                  void handleSafeChange(event.target.value)
                }}
                className="mt-2 w-full rounded-md border border-line bg-white px-3 py-2 text-base"
              >
                {safes.map((safe) => (
                  <option key={safe.id} value={safe.id}>
                    {safe.name}
                  </option>
                ))}
              </select>
            </label>
            <label className="block text-sm font-medium">
              Target
              <select
                value={targetId}
                onChange={(event) => setTargetId(event.target.value)}
                className="mt-2 w-full rounded-md border border-line bg-white px-3 py-2 text-base"
              >
                {targets.map((target) => (
                  <option key={target.id} value={target.id}>
                    {target.name} ({target.platformName})
                  </option>
                ))}
              </select>
              {targets.length === 0 ? (
                <span className="mt-1 block text-sm font-normal text-muted">
                  Register an enabled target in this safe first.
                </span>
              ) : null}
            </label>
            <label className="block text-sm font-medium">
              Username
              <input
                value={username}
                onChange={(event) => setUsername(event.target.value)}
                className="mt-2 w-full rounded-md border border-line px-3 py-2 text-base"
                autoComplete="off"
                spellCheck={false}
              />
            </label>
            <label className="block text-sm font-medium">
              Password
              <input
                type="password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                className="mt-2 w-full rounded-md border border-line px-3 py-2 text-base"
                autoComplete="new-password"
              />
              <span className="mt-1 block text-sm font-normal text-muted">
                Enter the current password for this target account. It is submitted once and never returned.
              </span>
            </label>
            {targets.find((target) => target.id === targetId)?.protocol === 'SSH' ? (
              <label className="flex items-start gap-3 text-sm font-medium md:col-span-2">
                <input
                  type="checkbox"
                  checked={reconcileAccountChecked}
                  onChange={(event) => setReconcileAccountChecked(event.target.checked)}
                  className="mt-1"
                />
                <span>
                  This is the reconciliation account
                  <span className="mt-1 block font-normal text-muted">
                    It can reset other passwords on this server through sudo. Users cannot connect with it.
                  </span>
                </span>
              </label>
            ) : null}
          </div>
          <button
            type="submit"
            disabled={saving || !safeId || !targetId}
            className="mt-5 rounded-md bg-brand px-4 py-2 text-sm font-medium text-white hover:bg-brand-strong disabled:opacity-70"
          >
            {saving ? 'Saving...' : 'Add account'}
          </button>
        </form>
      ) : administrator ? (
        <div className="mt-6 overflow-x-auto rounded-xl border border-line bg-panel shadow-sm">
          <table className="min-w-full text-left text-sm">
            <thead className="border-b border-line text-muted">
              <tr>
                <th className="px-4 py-3 font-medium">Username</th>
                <th className="px-4 py-3 font-medium">Safe</th>
                <th className="px-4 py-3 font-medium">Target</th>
                <th className="px-4 py-3 font-medium">Platform</th>
                <th className="px-4 py-3 font-medium">Status</th>
                <th className="px-4 py-3 font-medium">Credential</th>
                <th className="px-4 py-3 font-medium">Last rotated</th>
                <th className="px-4 py-3 font-medium">Action</th>
              </tr>
            </thead>
            <tbody>
              {accounts.map((account) => (
                <tr key={account.id} className="border-b border-line last:border-b-0">
                  <td className="px-4 py-4 font-medium">
                    {account.username}
                    {account.purpose === 'reconcile' ? (
                      <span className="ml-2 rounded-full bg-slate-100 px-2 py-0.5 text-xs font-medium text-ink">Reconcile</span>
                    ) : (
                      <span className="mt-1 block text-xs font-normal text-muted">{accessHoursLabel(account)}</span>
                    )}
                  </td>
                  <td className="px-4 py-4">{account.safeName}</td>
                  <td className="px-4 py-4">{account.targetName}</td>
                  <td className="px-4 py-4">{account.platformName}</td>
                  <td className="px-4 py-4">{statusLabel(account.status)}</td>
                  <td className="px-4 py-4">{credentialLabel(account.credentialState)}</td>
                  <td className="px-4 py-4 whitespace-nowrap">
                    {account.lastRotatedAt ? new Date(account.lastRotatedAt).toLocaleString() : 'Not yet'}
                  </td>
                  <td className="px-4 py-4">
                    <ActionMenu
                      label={`Actions for ${account.username}`}
                      items={
                        tab === 'archived'
                          ? [
                              {
                                label: 'Unarchive',
                                onSelect: () => {
                                  void handleStatusChange(account, 'active')
                                },
                              },
                            ]
                          : [
                              {
                                label: verifyingId === account.id ? 'Verifying...' : 'Verify',
                                disabled:
                                  account.status !== 'active' ||
                                  verifyingId === account.id ||
                                  rotatingId === account.id,
                                onSelect: () => {
                                  void handleVerify(account)
                                },
                              },
                              ...(account.canReconcile
                                ? [
                                    {
                                      label: reconcilingId === account.id ? 'Reconciling...' : 'Reconcile',
                                      disabled: reconcilingId === account.id,
                                      onSelect: () => {
                                        void handleReconcile(account)
                                      },
                                    },
                                  ]
                                : []),
                              ...(account.purpose === 'managed'
                                ? [
                                    {
                                      label: 'Access hours',
                                      onSelect: () => {
                                        openAccessHours(account)
                                      },
                                    },
                                  ]
                                : []),
                              {
                                label: rotatingId === account.id ? 'Changing password...' : 'Change password',
                                disabled:
                                  account.status !== 'active' ||
                                  verifyingId === account.id ||
                                  rotatingId === account.id,
                                onSelect: () => {
                                  void handleRotate(account)
                                },
                              },
                              {
                                label: account.status === 'active' ? 'Disable' : 'Enable',
                                onSelect: () => {
                                  void handleStatusChange(account, account.status === 'active' ? 'disabled' : 'active')
                                },
                              },
                              {
                                label: 'Archive',
                                onSelect: () => {
                                  void handleStatusChange(account, 'archived')
                                },
                              },
                              {
                                label: 'Delete',
                                danger: true,
                                onSelect: () => {
                                  void handleDelete(account)
                                },
                              },
                            ]
                      }
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {loading ? <p className="px-4 py-4 text-sm text-muted">Loading accounts...</p> : null}
          {!loading && accounts.length === 0 ? (
            <p className="px-4 py-4 text-sm text-muted">
              {tab === 'archived' ? 'No archived accounts.' : 'No accounts enrolled.'}
            </p>
          ) : null}
          <div className="flex items-center justify-between gap-3 border-t border-line px-4 py-3">
            <p className="text-sm text-muted">
              Page {page} of {pageCount}
            </p>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => {
                  void reload(page - 1).catch((caught: unknown) => {
                    setError(caught instanceof Error ? caught.message : 'Unable to load accounts.')
                  })
                }}
                className="rounded-md border border-line px-3 py-2 text-sm font-medium hover:bg-slate-100 disabled:opacity-50"
              >
                Previous page
              </button>
              <button
                type="button"
                disabled={page >= pageCount}
                onClick={() => {
                  void reload(page + 1).catch((caught: unknown) => {
                    setError(caught instanceof Error ? caught.message : 'Unable to load accounts.')
                  })
                }}
                className="rounded-md border border-line px-3 py-2 text-sm font-medium hover:bg-slate-100 disabled:opacity-50"
              >
                Next page
              </button>
            </div>
          </div>
        </div>
      ) : (
        <div className="mt-6 space-y-3">
          {loading ? <p className="rounded-2xl border border-line px-5 py-8 text-sm text-muted">Loading accounts...</p> : null}
          {!loading && accounts.length === 0 ? (
            <p className="rounded-2xl border border-line px-5 py-8 text-sm text-muted">No accounts are available to connect.</p>
          ) : null}
          {accounts.map((account) => {
            const ready = canStartSession(account)
            return (
              <article key={account.id} className="rounded-2xl border border-line bg-white p-5">
                <div className="min-w-0">
                  <h3 className="truncate text-lg font-semibold">{account.username}</h3>
                  <p className="mt-1 text-sm text-muted">
                    {account.platformName} · {account.targetName}
                  </p>
                  <p className="mt-1 text-sm text-muted">{account.safeName}</p>
                  <p className="mt-1 text-sm text-muted">Access hours: {accessHoursLabel(account)}</p>
                  {!account.accessOpen && account.accessStart && account.accessEnd ? (
                    <p className="mt-1 text-sm text-ink">
                      This account can be used from {account.accessStart} to {account.accessEnd}.
                    </p>
                  ) : null}
                </div>
                <div className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                  <div className="flex flex-wrap gap-2">
                    <span className="rounded-full bg-slate-100 px-2.5 py-1 text-xs font-medium text-ink">
                      {statusLabel(account.status)}
                    </span>
                    <span
                      className={`rounded-full px-2.5 py-1 text-xs font-medium ${
                        account.credentialState === 'verified' ? 'bg-emerald-50 text-emerald-800' : 'bg-slate-100 text-ink'
                      }`}
                    >
                      {credentialLabel(account.credentialState)}
                    </span>
                  </div>
                  {account.canShowPassword || (account.canConnect && (account.protocol === 'SSH' || account.protocol === 'RDP')) ? (
                    <div className="flex w-full flex-col gap-2 sm:w-auto sm:flex-row">
                      {account.canShowPassword ? (
                        <button
                          type="button"
                          disabled={revealingId === account.id || !account.accessOpen}
                          onClick={() => {
                            void handleReveal(account)
                          }}
                          className="inline-flex w-full items-center justify-center rounded-xl border border-line bg-white px-4 py-2.5 text-sm font-medium text-ink hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50 sm:w-auto"
                        >
                          {revealingId === account.id ? 'Showing...' : 'Show password'}
                        </button>
                      ) : null}
                      {account.canConnect && (account.protocol === 'SSH' || account.protocol === 'RDP') ? (
                        <>
                      <button
                        type="button"
                        disabled={account.status !== 'active' || verifyingId === account.id || connectingId === account.id}
                        onClick={() => {
                          void handleVerify(account)
                        }}
                        className="inline-flex w-full items-center justify-center rounded-xl border border-line bg-white px-4 py-2.5 text-sm font-medium text-ink hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50 sm:w-auto"
                      >
                        {verifyingId === account.id ? 'Verifying...' : 'Verify'}
                      </button>
                      <button
                        type="button"
                        disabled={!ready || connectingId === account.id || verifyingId === account.id}
                        onClick={() => {
                          void handleConnect(account)
                        }}
                        className="inline-flex w-full items-center justify-center rounded-xl bg-brand px-4 py-2.5 text-sm font-medium text-white hover:bg-brand-strong disabled:cursor-not-allowed disabled:opacity-50 sm:w-auto"
                      >
                        {connectingId === account.id ? 'Connecting...' : 'Connect'}
                      </button>
                        </>
                      ) : null}
                    </div>
                  ) : (
                    <p className="text-sm text-muted">Connect is not available for this account.</p>
                  )}
                </div>
              </article>
            )
          })}
          {total > pageSize ? (
            <div className="flex flex-col gap-3 pt-2 sm:flex-row sm:items-center sm:justify-between">
              <p className="text-sm text-muted">
                Page {page} of {pageCount}
              </p>
              <div className="flex gap-2">
                <button
                  type="button"
                  disabled={page <= 1}
                  onClick={() => {
                    void reload(page - 1).catch((caught: unknown) => {
                      setError(caught instanceof Error ? caught.message : 'Unable to load accounts.')
                    })
                  }}
                  className="flex-1 rounded-xl border border-line px-3 py-2 text-sm font-medium hover:bg-slate-50 disabled:opacity-50 sm:flex-none"
                >
                  Previous
                </button>
                <button
                  type="button"
                  disabled={page >= pageCount}
                  onClick={() => {
                    void reload(page + 1).catch((caught: unknown) => {
                      setError(caught instanceof Error ? caught.message : 'Unable to load accounts.')
                    })
                  }}
                  className="flex-1 rounded-xl border border-line px-3 py-2 text-sm font-medium hover:bg-slate-50 disabled:opacity-50 sm:flex-none"
                >
                  Next
                </button>
              </div>
            </div>
          ) : null}
        </div>
      )}
      {accessAccount ? (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
          onMouseDown={closeAccessHours}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="access-hours-title"
            className="w-full max-w-md rounded-2xl border border-line bg-white p-6 shadow-lg"
            onMouseDown={(event) => {
              event.stopPropagation()
            }}
            onKeyDown={(event) => {
              if (event.key === 'Escape') {
                closeAccessHours()
              }
            }}
          >
            <h3 id="access-hours-title" className="text-lg font-semibold">
              Access hours for {accessAccount.username}
            </h3>
            <p className="mt-1 text-sm text-muted">
              Users can connect and show the password only during these hours. Times use Singapore time. If the start is later than the end, the window continues past midnight.
            </p>
            <div className="mt-4 grid gap-4 sm:grid-cols-2">
              <label className="block text-sm font-medium">
                From
                <input
                  type="time"
                  value={accessStart}
                  onChange={(event) => setAccessStart(event.target.value)}
                  className="mt-2 w-full rounded-xl border border-line px-3 py-2 text-base"
                />
              </label>
              <label className="block text-sm font-medium">
                To
                <input
                  type="time"
                  value={accessEnd}
                  onChange={(event) => setAccessEnd(event.target.value)}
                  className="mt-2 w-full rounded-xl border border-line px-3 py-2 text-base"
                />
              </label>
            </div>
            <div className="mt-5 flex flex-wrap gap-2">
              <button
                type="button"
                disabled={savingAccess}
                onClick={() => {
                  void handleAccessHours(false)
                }}
                className="inline-flex rounded-xl bg-brand px-4 py-2.5 text-sm font-medium text-white hover:bg-brand-strong disabled:opacity-70"
              >
                {savingAccess ? 'Saving...' : 'Save'}
              </button>
              <button
                type="button"
                disabled={savingAccess}
                onClick={() => {
                  void handleAccessHours(true)
                }}
                className="inline-flex rounded-xl border border-line px-4 py-2.5 text-sm font-medium hover:bg-slate-50 disabled:opacity-70"
              >
                Allow any time
              </button>
              <button
                type="button"
                disabled={savingAccess}
                onClick={closeAccessHours}
                className="inline-flex rounded-xl border border-line px-4 py-2.5 text-sm font-medium hover:bg-slate-50 disabled:opacity-70"
              >
                Cancel
              </button>
            </div>
          </div>
        </div>
      ) : null}
      {revealed ? (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
          onMouseDown={hidePassword}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="revealed-password-title"
            className="w-full max-w-md rounded-2xl border border-line bg-white p-6 shadow-lg"
            onMouseDown={(event) => {
              event.stopPropagation()
            }}
            onKeyDown={(event) => {
              if (event.key === 'Escape') {
                hidePassword()
              }
            }}
          >
            <h3 id="revealed-password-title" className="text-lg font-semibold">
              Password for {revealed.username}
            </h3>
            <p className="mt-1 text-sm text-muted">{revealed.targetName}</p>
            <input
              readOnly
              value={revealed.password}
              aria-label="Current password"
              autoComplete="off"
              spellCheck={false}
              className="mt-4 w-full rounded-xl border border-line bg-slate-50 px-3 py-2 font-mono text-sm"
            />
            <button
              type="button"
              autoFocus
              onClick={hidePassword}
              className="mt-4 inline-flex rounded-xl bg-brand px-4 py-2.5 text-sm font-medium text-white hover:bg-brand-strong"
            >
              Hide
            </button>
          </div>
        </div>
      ) : null}
    </section>
  )
}
