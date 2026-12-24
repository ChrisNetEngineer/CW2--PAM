import { type FormEvent, useEffect, useState } from 'react'
import { createPortal } from 'react-dom'
import { useSearchParams } from 'react-router'
import { RefreshButton } from '@/components/RefreshButton'
import { useAuth } from '@/features/auth/AuthProvider'
import {
  fetchSessionInput,
  fetchSessions,
  terminateSession,
  type SessionInputEvent,
  type SessionListPage,
} from '@/lib/api'

function displayInput(text: string): string {
  return text.replace(/\t/g, '⇥')
}

function statusLabel(status: string): string {
  if (status === 'requested' || status === 'connecting' || status === 'active' || status === 'closing') {
    return status === 'active' ? 'Active' : status[0]?.toUpperCase() + status.slice(1)
  }
  return status[0]?.toUpperCase() + status.slice(1)
}

export function SessionsPage() {
  const { user } = useAuth()
  const [params] = useSearchParams()
  const initialStatus = params.get('status')
  const [result, setResult] = useState<SessionListPage | null>(null)
  const [page, setPage] = useState(1)
  const [status, setStatus] = useState(
    initialStatus === 'live' || initialStatus === 'closed' || initialStatus === 'failed' || initialStatus === 'interrupted'
      ? initialStatus
      : '',
  )
  const [userFilter, setUserFilter] = useState('')
  const [userDraft, setUserDraft] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [refreshKey, setRefreshKey] = useState(0)
  const [terminatingId, setTerminatingId] = useState<string | null>(null)
  const [inputSessionId, setInputSessionId] = useState<string | null>(null)
  const [inputLabel, setInputLabel] = useState('')
  const [inputItems, setInputItems] = useState<SessionInputEvent[]>([])
  const [inputLoading, setInputLoading] = useState(false)
  const [inputError, setInputError] = useState<string | null>(null)

  const pageCount = Math.max(1, Math.ceil((result?.total ?? 0) / (result?.pageSize ?? 8)))

  useEffect(() => {
    document.title = 'Sessions'
  }, [])

  useEffect(() => {
    if (!inputSessionId) {
      return
    }
    const timer = window.setInterval(() => {
      void fetchSessionInput(inputSessionId, false)
        .then(setInputItems)
        .catch(() => undefined)
    }, 2000)
    return () => {
      window.clearInterval(timer)
    }
  }, [inputSessionId])

  useEffect(() => {
    let active = true
    setLoading(true)
    fetchSessions({ page, status, user: userFilter })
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
          setError(caught instanceof Error ? caught.message : 'Unable to load sessions.')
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
  }, [page, status, userFilter, refreshKey])

  function handleUserSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setPage(1)
    setUserFilter(userDraft.trim())
  }

  async function loadInput(sessionId: string, recordView: boolean) {
    setInputLoading(true)
    setInputError(null)
    try {
      setInputItems(await fetchSessionInput(sessionId, recordView))
    } catch (caught) {
      setInputError(caught instanceof Error ? caught.message : 'Unable to load the session input.')
    } finally {
      setInputLoading(false)
    }
  }

  function closeInput() {
    setInputSessionId(null)
    setInputItems([])
    setInputError(null)
  }

  function handleViewInput(sessionId: string, label: string) {
    setInputSessionId(sessionId)
    setInputLabel(label)
    void loadInput(sessionId, true)
  }

  useEffect(() => {
    if (!inputSessionId) {
      return
    }
    const previousOverflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    function handleKey(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        closeInput()
      }
    }
    window.addEventListener('keydown', handleKey)
    return () => {
      document.body.style.overflow = previousOverflow
      window.removeEventListener('keydown', handleKey)
    }
  }, [inputSessionId])

  async function handleTerminate(sessionId: string, label: string) {
    if (!user) {
      return
    }
    if (!window.confirm(`Terminate the live session for ${label}? The connected user will be disconnected.`)) {
      return
    }
    setTerminatingId(sessionId)
    setError(null)
    try {
      await terminateSession(user.csrfToken, sessionId)
      setRefreshKey((current) => current + 1)
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to terminate the session.')
    } finally {
      setTerminatingId(null)
    }
  }

  return (
    <section className="w-full">
      <div>
        <p className="text-sm font-medium text-brand">Administration</p>
        <h2 className="mt-2 text-3xl font-semibold tracking-tight sm:text-4xl">Sessions</h2>
        <p className="mt-3 text-base text-muted sm:text-lg">
          Review privileged connections. View input shows past commands and the time each one was entered. Terminate ends a live session immediately and releases the account.
        </p>
      </div>

      <form className="mt-6 grid gap-3 sm:grid-cols-[1fr_auto_auto]" onSubmit={handleUserSubmit}>
        <label className="text-sm font-medium">
          User
          <span className="mt-2 flex gap-2">
            <input
              value={userDraft}
              onChange={(event) => setUserDraft(event.target.value)}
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
          Status
          <select
            value={status}
            onChange={(event) => {
              setStatus(event.target.value)
              setPage(1)
            }}
            className="mt-2 w-full rounded-xl border border-line bg-white px-3 py-2 text-base font-normal"
          >
            <option value="">All sessions</option>
            <option value="live">Live</option>
            <option value="closed">Closed</option>
            <option value="failed">Failed</option>
            <option value="interrupted">Interrupted</option>
          </select>
        </label>
        <div className="flex items-end justify-end">
          <RefreshButton
            refreshing={loading}
            onRefresh={() => {
              setRefreshKey((current) => current + 1)
            }}
          />
        </div>
      </form>

      {error ? (
        <p role="alert" className="mt-6 rounded-xl border border-line bg-slate-50 px-4 py-3 text-sm">
          {error}
        </p>
      ) : null}

      <div className="mt-6 overflow-x-auto rounded-xl border border-line bg-white">
        <table className="min-w-full text-left text-sm">
          <thead className="border-b border-line text-muted">
            <tr>
              <th className="px-4 py-3 font-medium">Started</th>
              <th className="px-4 py-3 font-medium">User</th>
              <th className="px-4 py-3 font-medium">Account</th>
              <th className="px-4 py-3 font-medium">Target</th>
              <th className="px-4 py-3 font-medium">Status</th>
              <th className="px-4 py-3 font-medium">Action</th>
            </tr>
          </thead>
          <tbody>
            {(result?.items ?? []).map((item) => (
              <tr key={item.id} className="border-b border-line last:border-b-0">
                <td className="whitespace-nowrap px-4 py-4">
                  {new Date(item.connectedAt ?? item.createdAt).toLocaleString()}
                </td>
                <td className="px-4 py-4">
                  <p className="font-medium">{item.userDisplayName}</p>
                  <p className="text-muted">{item.userUsername}</p>
                </td>
                <td className="px-4 py-4">
                  <p className="font-medium">{item.accountUsername}</p>
                  <p className="text-muted">{item.protocol}</p>
                </td>
                <td className="px-4 py-4">
                  <p>{item.targetName}</p>
                  <p className="text-muted">{item.safeName}</p>
                </td>
                <td className="px-4 py-4">
                  <p className="font-medium">{statusLabel(item.status)}</p>
                  {item.endReason ? <p className="text-muted">{item.endReason}</p> : null}
                </td>
                <td className="px-4 py-4">
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        handleViewInput(item.id, `${item.userDisplayName} on ${item.accountUsername}`)
                      }}
                      className="rounded-md border border-line bg-white px-3 py-2 text-sm font-medium hover:bg-slate-50"
                    >
                      View input
                    </button>
                    {item.live ? (
                      <button
                        type="button"
                        disabled={terminatingId === item.id}
                        onClick={() => {
                          void handleTerminate(item.id, `${item.userDisplayName} on ${item.accountUsername}`)
                        }}
                        className="rounded-md border border-red-200 bg-white px-3 py-2 text-sm font-medium text-red-600 hover:bg-red-50 disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        {terminatingId === item.id ? 'Terminating...' : 'Terminate'}
                      </button>
                    ) : null}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {loading ? <p className="px-4 py-4 text-sm text-muted">Loading sessions...</p> : null}
        {!loading && (result?.items.length ?? 0) === 0 ? (
          <p className="px-4 py-4 text-sm text-muted">No matching sessions.</p>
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

      {inputSessionId
        ? createPortal(
            <div
              className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
              onClick={closeInput}
            >
              <section
                role="dialog"
                aria-modal="true"
                aria-labelledby="past-activity-title"
                className="flex max-h-[min(36rem,calc(100dvh-2rem))] w-full max-w-2xl flex-col rounded-xl border border-line bg-white p-4 shadow-lg sm:p-6"
                onClick={(event) => {
                  event.stopPropagation()
                }}
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <h3 id="past-activity-title" className="text-lg font-semibold">
                      Past activity
                    </h3>
                    <p className="mt-1 text-sm text-muted">
                      {inputLabel}. Each row shows a command or typed entry and the time it was entered. The stored account password is not included.
                    </p>
                  </div>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      disabled={inputLoading}
                      onClick={() => {
                        void loadInput(inputSessionId, false)
                      }}
                      className="rounded-md border border-line px-3 py-2 text-sm font-medium hover:bg-slate-50 disabled:opacity-50"
                    >
                      {inputLoading ? 'Refreshing...' : 'Refresh input'}
                    </button>
                    <button
                      type="button"
                      onClick={closeInput}
                      className="rounded-md border border-line px-3 py-2 text-sm font-medium hover:bg-slate-50"
                    >
                      Close
                    </button>
                  </div>
                </div>
                {inputError ? (
                  <p role="alert" className="mt-4 rounded-xl border border-line bg-slate-50 px-4 py-3 text-sm">
                    {inputError}
                  </p>
                ) : null}
                {inputLoading && inputItems.length === 0 ? (
                  <p className="mt-4 text-sm text-muted">Loading recorded input...</p>
                ) : null}
                {!inputLoading && inputItems.length === 0 && !inputError ? (
                  <p className="mt-4 text-sm text-muted">No past activity has been recorded for this session.</p>
                ) : null}
                {inputItems.length > 0 ? (
                  <div className="mt-4 min-h-0 flex-1 overflow-auto">
                    <table className="min-w-full text-left text-sm">
                      <thead className="sticky top-0 border-b border-line bg-white text-muted">
                        <tr>
                          <th className="px-3 py-3 font-medium">Time</th>
                          <th className="px-3 py-3 font-medium">Command</th>
                        </tr>
                      </thead>
                      <tbody>
                        {inputItems.map((item) => (
                          <tr key={`${item.occurredAt}-${item.text}-${item.submitted}`} className="border-b border-line last:border-b-0">
                            <td className="whitespace-nowrap px-3 py-3 text-muted">
                              {new Date(item.occurredAt).toLocaleString()}
                            </td>
                            <td className="px-3 py-3">
                              <pre className="whitespace-pre-wrap break-words font-mono text-sm text-ink">{displayInput(item.text)}</pre>
                              {!item.submitted ? <p className="mt-1 text-xs text-muted">Typed, not entered</p> : null}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : null}
              </section>
            </div>,
            document.body,
          )
        : null}
    </section>
  )
}
