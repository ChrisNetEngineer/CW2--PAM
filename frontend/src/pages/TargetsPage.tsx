import { type FormEvent, useEffect, useState } from 'react'
import { ActionMenu } from '@/components/ActionMenu'
import { RefreshButton } from '@/components/RefreshButton'
import { useAuth } from '@/features/auth/AuthProvider'
import {
  createTarget,
  deleteTarget,
  fetchAssignableSafes,
  fetchPlatforms,
  fetchTargetAllowlist,
  fetchTargets,
  updateTarget,
  type AssignableSafe,
  type ManagedTarget,
  type PlatformOption,
  type TargetAllowlist,
} from '@/lib/api'

export function TargetsPage() {
  const { user } = useAuth()
  const administrator = user?.role === 'administrator'
  const [targets, setTargets] = useState<ManagedTarget[]>([])
  const [platforms, setPlatforms] = useState<PlatformOption[]>([])
  const [safes, setSafes] = useState<AssignableSafe[]>([])
  const [allowlist, setAllowlist] = useState<TargetAllowlist | null>(null)
  const [safeId, setSafeId] = useState('')
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(5)
  const [total, setTotal] = useState(0)
  const [tab, setTab] = useState<'view' | 'add'>('view')
  const [name, setName] = useState('')
  const [address, setAddress] = useState('')
  const [protocol, setProtocol] = useState<'SSH' | 'RDP'>('SSH')
  const [port, setPort] = useState('22')
  const [platformId, setPlatformId] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [refreshing, setRefreshing] = useState(false)

  const pageCount = Math.max(1, Math.ceil(total / pageSize))
  async function reload(nextPage = page) {
    const nextTargets = await fetchTargets(nextPage)
    setTargets(nextTargets.items)
    setPage(nextTargets.page)
    setPageSize(nextTargets.pageSize)
    setTotal(nextTargets.total)

    if (!administrator) {
      return
    }

    const [nextPlatforms, nextSafes, nextAllowlist] = await Promise.all([
      fetchPlatforms(),
      fetchAssignableSafes(),
      fetchTargetAllowlist(),
    ])
    setPlatforms(nextPlatforms)
    setSafes(nextSafes)
    setAllowlist(nextAllowlist)
    setPlatformId((current) => {
      if (nextPlatforms.some((platform) => platform.id === current)) {
        return current
      }
      return nextPlatforms.find((platform) => platform.protocol === 'SSH')?.id ?? nextPlatforms[0]?.id ?? ''
    })
    setSafeId((current) => {
      if (nextSafes.some((safe) => safe.id === current)) {
        return current
      }
      return nextSafes[0]?.id ?? ''
    })
  }

  useEffect(() => {
    document.title = 'Targets'
  }, [])

  useEffect(() => {
    reload().catch((caught: unknown) => {
      setError(caught instanceof Error ? caught.message : 'Unable to load targets.')
    })
  }, [])

  function handlePlatformChange(nextPlatformId: string) {
    const platform = platforms.find((item) => item.id === nextPlatformId)
    setPlatformId(nextPlatformId)
    if (!platform) {
      return
    }
    setProtocol(platform.protocol)
    setPort(platform.protocol === 'SSH' ? '22' : '3389')
  }

  async function handleCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!user) {
      return
    }

    const nextName = name.trim()
    const nextAddress = address.trim()
    const nextPort = Number(port)
    if (!nextName || !nextAddress || !platformId || !safeId) {
      setError('Enter the target name, address, platform, and safe.')
      return
    }
    if (!Number.isInteger(nextPort)) {
      setError('Enter a valid port.')
      return
    }

    setError(null)
    setSaving(true)
    try {
      await createTarget(user.csrfToken, {
        name: nextName,
        address: nextAddress,
        port: nextPort,
        protocol,
        platformId,
        safeId,
      })
      setName('')
      setAddress('')
      await reload(1)
      setTab('view')
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to register the target.')
    } finally {
      setSaving(false)
    }
  }

  async function handleDelete(target: ManagedTarget) {
    if (!user) {
      return
    }
    if (!window.confirm(`Delete ${target.name}? Accounts on this target will also be deleted. This cannot be undone.`)) {
      return
    }
    setError(null)
    try {
      await deleteTarget(user.csrfToken, target.id)
      const nextPage = targets.length === 1 && page > 1 ? page - 1 : page
      await reload(nextPage)
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to delete the target.')
    }
  }

  async function handleEnabledChange(target: ManagedTarget) {
    if (!user) {
      return
    }
    setError(null)
    try {
      await updateTarget(user.csrfToken, target.id, !target.enabled)
      await reload()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to update the target.')
    }
  }

  return (
    <section className="w-full">
      <div>
        <p className="text-base font-medium text-brand">{administrator ? 'Administration' : 'Inventory'}</p>
        <h2 className="mt-2 text-4xl font-semibold tracking-tight">Targets</h2>
        <p className="mt-3 text-lg text-muted">
          Register approved lab servers. The address must be on the target allowlist. The host fingerprint is recorded automatically after the first successful connection.
        </p>
      </div>

      <div className={`mt-6 flex flex-wrap items-center gap-3 ${administrator ? 'justify-between' : 'justify-end'}`}>
        {administrator ? (
          <div role="tablist" aria-label="Target management" className="flex gap-2">
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'view'}
              onClick={() => setTab('view')}
              className={`rounded-md px-4 py-2 text-sm font-medium ${
                tab === 'view' ? 'bg-brand text-white' : 'border border-line bg-panel text-ink hover:bg-slate-100'
              }`}
            >
              View targets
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
              Add target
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
                setError(caught instanceof Error ? caught.message : 'Unable to load targets.')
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

      {administrator && tab === 'add' ? (
        <form className="mt-6 rounded-xl border border-line bg-panel p-6 shadow-sm" onSubmit={handleCreate}>
          <h3 className="text-xl font-semibold">Add target</h3>
          <div className="mt-5 grid gap-4 md:grid-cols-2">
            <label className="block text-sm font-medium">
              Name
              <input
                value={name}
                onChange={(event) => setName(event.target.value)}
                className="mt-2 w-full rounded-md border border-line px-3 py-2 text-base"
              />
            </label>
            <label className="block text-sm font-medium">
              Address
              <input
                value={address}
                onChange={(event) => setAddress(event.target.value)}
                className="mt-2 w-full rounded-md border border-line px-3 py-2 text-base"
                spellCheck={false}
              />
              <span className="mt-1 block text-sm font-normal text-muted">
                {allowlist
                  ? `Allowed addresses: ${allowlist.addresses.join(', ')}. Allowed ports: ${allowlist.ports.join(', ')}.`
                  : 'Loading allowed addresses...'}
              </span>
            </label>
            <label className="block text-sm font-medium">
              Platform
              <select
                value={platformId}
                onChange={(event) => handlePlatformChange(event.target.value)}
                className="mt-2 w-full rounded-md border border-line bg-white px-3 py-2 text-base"
              >
                {platforms.map((platform) => (
                  <option key={platform.id} value={platform.id}>
                    {platform.name}
                  </option>
                ))}
              </select>
            </label>
            <label className="block text-sm font-medium">
              Safe
              <select
                value={safeId}
                onChange={(event) => setSafeId(event.target.value)}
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
              Port
              <input
                value={port}
                onChange={(event) => setPort(event.target.value)}
                className="mt-2 w-full rounded-md border border-line px-3 py-2 text-base"
              />
            </label>
          </div>
          <button
            type="submit"
            disabled={saving}
            className="mt-5 rounded-md bg-brand px-4 py-2 text-sm font-medium text-white hover:bg-brand-strong disabled:opacity-70"
          >
            {saving ? 'Saving...' : 'Add target'}
          </button>
        </form>
      ) : (
        <div className="mt-6 overflow-x-auto rounded-xl border border-line bg-panel shadow-sm">
          <table className="min-w-full text-left text-sm">
            <thead className="border-b border-line text-muted">
              <tr>
                <th className="px-4 py-3 font-medium">Target</th>
                <th className="px-4 py-3 font-medium">Endpoint</th>
                <th className="px-4 py-3 font-medium">Platform</th>
                <th className="px-4 py-3 font-medium">Safe</th>
                <th className="px-4 py-3 font-medium">Host identity</th>
                <th className="px-4 py-3 font-medium">Status</th>
                <th className="px-4 py-3 font-medium">Action</th>
              </tr>
            </thead>
            <tbody>
              {targets.map((target) => (
                <tr key={target.id} className="border-b border-line last:border-b-0">
                  <td className="px-4 py-4 font-medium">{target.name}</td>
                  <td className="px-4 py-4">
                    {target.address}:{target.port} {target.protocol}
                  </td>
                  <td className="px-4 py-4">{target.platformName}</td>
                  <td className="px-4 py-4">{target.safeName}</td>
                  <td className="max-w-48 truncate px-4 py-4" title={target.hostIdentity ?? 'Recorded after first connection'}>
                    {target.hostIdentity ?? 'Recorded after first connection'}
                  </td>
                  <td className="px-4 py-4">{target.enabled ? 'Enabled' : 'Disabled'}</td>
                  <td className="px-4 py-4">
                    <ActionMenu
                      label={`Actions for ${target.name}`}
                      items={[
                        ...(administrator
                          ? [
                              {
                                label: target.enabled ? 'Disable' : 'Enable',
                                onSelect: () => {
                                  void handleEnabledChange(target)
                                },
                              },
                            ]
                          : []),
                        {
                          label: 'Delete',
                          danger: true,
                          onSelect: () => {
                            void handleDelete(target)
                          },
                        },
                      ]}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {targets.length === 0 ? <p className="px-4 py-4 text-sm text-muted">No targets registered.</p> : null}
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
                    setError(caught instanceof Error ? caught.message : 'Unable to load targets.')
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
                    setError(caught instanceof Error ? caught.message : 'Unable to load targets.')
                  })
                }}
                className="rounded-md border border-line px-3 py-2 text-sm font-medium hover:bg-slate-100 disabled:opacity-50"
              >
                Next page
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  )
}
