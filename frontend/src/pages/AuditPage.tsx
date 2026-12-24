import { type FormEvent, useEffect, useState } from 'react'
import { RefreshButton } from '@/components/RefreshButton'
import { fetchAuditEvents, type AuditEvent, type AuditPage } from '@/lib/api'

function eventDetail(event: AuditEvent): string {
  const parts = [
    event.accountUsername ?? event.metadata.username,
    event.safeName ?? event.metadata.name,
    event.reasonCode,
  ].filter((part): part is string => Boolean(part))
  return parts.length > 0 ? parts.join(' · ') : '—'
}

function actorLabel(event: AuditEvent): string {
  if (event.actorDisplayName && event.actorUsername) {
    return `${event.actorDisplayName} (${event.actorUsername})`
  }
  return event.actorType === 'system' ? 'System' : 'Unknown user'
}

export function AuditPage() {
  const [result, setResult] = useState<AuditPage | null>(null)
  const [page, setPage] = useState(1)
  const [action, setAction] = useState('')
  const [outcome, setOutcome] = useState('')
  const [actor, setActor] = useState('')
  const [actorDraft, setActorDraft] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [refreshKey, setRefreshKey] = useState(0)

  const pageCount = Math.max(1, Math.ceil((result?.total ?? 0) / (result?.pageSize ?? 8)))

  useEffect(() => {
    document.title = 'Audit'
  }, [])

  useEffect(() => {
    let active = true
    setLoading(true)
    fetchAuditEvents({ page, action, outcome, actor })
      .then((next) => {
        if (!active) {
          return
        }
        setResult(next)
        setPage(next.page)
        setError(null)
      })
      .catch((caught: unknown) => {
        if (active) {
          setError(caught instanceof Error ? caught.message : 'Unable to load the audit log.')
        }
      })
      .finally(() => {
        if (active) {
          setLoading(false)
        }
      })
    return () => {
      active = false
    }
  }, [page, action, outcome, actor, refreshKey])

  function handleActorSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setPage(1)
    setActor(actorDraft.trim())
  }

  return (
    <section className="w-full">
      <div>
        <p className="text-sm font-medium text-brand">Administration</p>
        <h2 className="mt-2 text-3xl font-semibold tracking-tight sm:text-4xl">Audit</h2>
        <p className="mt-3 text-base text-muted sm:text-lg">
          Security events are recorded. Opening a page or listing records is not recorded.
        </p>
      </div>

      <form className="mt-6 grid gap-3 sm:grid-cols-[1fr_1fr_auto]" onSubmit={handleActorSubmit}>
        <label className="text-sm font-medium">
          Actor
          <span className="mt-2 flex gap-2">
            <input
              value={actorDraft}
              onChange={(event) => setActorDraft(event.target.value)}
              className="w-full rounded-xl border border-line bg-white px-3 py-2 text-base font-normal"
              placeholder="Name or username"
            />
            <button
              type="submit"
              className="rounded-xl border border-line px-3 py-2 text-sm font-medium hover:bg-slate-50"
            >
              Search
            </button>
          </span>
        </label>
        <label className="text-sm font-medium">
          Action
          <select
            value={action}
            onChange={(event) => {
              setAction(event.target.value)
              setPage(1)
            }}
            className="mt-2 w-full rounded-xl border border-line bg-white px-3 py-2 text-base font-normal"
          >
            <option value="">All actions</option>
            {(result?.actions ?? []).map((item) => (
              <option key={item} value={item}>
                {item}
              </option>
            ))}
          </select>
        </label>
        <label className="text-sm font-medium">
          Outcome
          <select
            value={outcome}
            onChange={(event) => {
              setOutcome(event.target.value)
              setPage(1)
            }}
            className="mt-2 w-full rounded-xl border border-line bg-white px-3 py-2 text-base font-normal"
          >
            <option value="">All outcomes</option>
            <option value="success">Success</option>
            <option value="failure">Failure</option>
            <option value="denied">Denied</option>
          </select>
        </label>
      </form>

      <div className="mt-4 flex justify-end">
        <RefreshButton
          refreshing={loading}
          onRefresh={() => {
            setRefreshKey((current) => current + 1)
          }}
        />
      </div>

      {error ? (
        <p role="alert" className="mt-6 rounded-xl border border-line bg-slate-50 px-4 py-3 text-sm">
          {error}
        </p>
      ) : null}

      <div className="mt-6 overflow-x-auto rounded-xl border border-line bg-white">
        <table className="min-w-full text-left text-sm">
          <thead className="border-b border-line text-muted">
            <tr>
              <th className="px-4 py-3 font-medium">When</th>
              <th className="px-4 py-3 font-medium">Actor</th>
              <th className="px-4 py-3 font-medium">Action</th>
              <th className="px-4 py-3 font-medium">Outcome</th>
              <th className="px-4 py-3 font-medium">Detail</th>
            </tr>
          </thead>
          <tbody>
            {(result?.items ?? []).map((event) => (
              <tr key={event.id} className="border-b border-line last:border-b-0">
                <td className="whitespace-nowrap px-4 py-4">{new Date(event.occurredAt).toLocaleString()}</td>
                <td className="px-4 py-4">{actorLabel(event)}</td>
                <td className="px-4 py-4 font-medium">{event.action}</td>
                <td className="px-4 py-4 capitalize">{event.outcome}</td>
                <td className="px-4 py-4 text-muted">{eventDetail(event)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {loading ? <p className="px-4 py-4 text-sm text-muted">Loading audit events...</p> : null}
        {!loading && (result?.items.length ?? 0) === 0 ? (
          <p className="px-4 py-4 text-sm text-muted">No matching audit events.</p>
        ) : null}
        <div className="flex flex-col gap-3 border-t border-line px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
          <p className="text-sm text-muted">
            Page {result?.page ?? page} of {pageCount}
          </p>
          <div className="flex gap-2">
            <button
              type="button"
              disabled={page <= 1 || loading}
              onClick={() => setPage((current) => Math.max(1, current - 1))}
              className="rounded-xl border border-line px-3 py-2 text-sm font-medium hover:bg-slate-50 disabled:opacity-50"
            >
              Previous page
            </button>
            <button
              type="button"
              disabled={page >= pageCount || loading}
              onClick={() => setPage((current) => current + 1)}
              className="rounded-xl border border-line px-3 py-2 text-sm font-medium hover:bg-slate-50 disabled:opacity-50"
            >
              Next page
            </button>
          </div>
        </div>
      </div>
    </section>
  )
}
