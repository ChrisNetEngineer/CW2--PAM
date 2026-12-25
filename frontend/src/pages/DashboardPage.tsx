import { useEffect, useState } from 'react'
import { Link } from 'react-router'
import { BarChart } from '@/components/BarChart'
import { PieChart } from '@/components/PieChart'
import { RefreshButton } from '@/components/RefreshButton'
import { fetchDashboardSummary, type DashboardChartSlice, type DashboardSummary } from '@/lib/api'

const cards = [
  { key: 'users', label: 'Enabled users' },
  { key: 'safes', label: 'Active safes' },
  { key: 'accounts', label: 'Managed accounts' },
  { key: 'activeSessions', label: 'Active sessions' },
] as const

const credentialColors: Record<string, string> = {
  verified: '#1f7a4d',
  unverified: '#c47b17',
  rotation_pending: '#1f4e79',
  unknown: '#64748b',
}

const sessionColors: Record<string, string> = {
  live: '#1f7a4d',
  closed: '#1f4e79',
  failed: '#c2413b',
  interrupted: '#c47b17',
}

function withColors(slices: DashboardChartSlice[], colors: Record<string, string>, fallback: string) {
  return slices.map((slice) => ({
    ...slice,
    color: colors[slice.key] ?? fallback,
  }))
}

function dayLabel(value: string): string {
  const date = new Date(`${value}T00:00:00`)
  if (Number.isNaN(date.getTime())) {
    return value
  }
  return date.toLocaleDateString(undefined, { day: 'numeric' })
}

export function DashboardPage() {
  const [summary, setSummary] = useState<DashboardSummary | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [refreshing, setRefreshing] = useState(false)

  async function loadSummary() {
    setRefreshing(true)
    try {
      const data = await fetchDashboardSummary()
      setSummary(data)
      setError(null)
    } catch {
      setError('The dashboard could not be loaded.')
    } finally {
      setRefreshing(false)
    }
  }

  useEffect(() => {
    document.title = 'Dashboard'
  }, [])

  useEffect(() => {
    void loadSummary()
  }, [])

  return (
    <section className="flex h-full min-h-0 w-full flex-col">
      <div className="flex shrink-0 items-center justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-2xl font-semibold tracking-tight">Dashboard</h2>
          <p className="truncate text-sm text-muted">
            Event history is on the{' '}
            <Link to="/audit" className="font-medium text-brand hover:text-brand-strong">
              Audit
            </Link>{' '}
            page.
          </p>
        </div>
        <RefreshButton
          refreshing={refreshing}
          onRefresh={() => {
            void loadSummary()
          }}
        />
      </div>

      {error ? (
        <p role="alert" className="mt-3 shrink-0 rounded-md border border-line bg-panel px-3 py-2 text-sm">
          {error}
        </p>
      ) : null}

      <div className="mt-3 grid shrink-0 grid-cols-2 gap-2 md:grid-cols-4">
        {cards.map((card) => (
          <article key={card.key} className="rounded-xl border border-line bg-panel px-3 py-2 shadow-sm">
            <h3 className="text-xs font-semibold tracking-wide text-muted uppercase">{card.label}</h3>
            {card.key === 'activeSessions' ? (
              <Link to="/sessions?status=live" className="mt-0.5 block text-2xl font-semibold text-ink hover:text-brand">
                {summary ? summary.counts[card.key] : '—'}
              </Link>
            ) : (
              <p className="mt-0.5 text-2xl font-semibold">{summary ? summary.counts[card.key] : '—'}</p>
            )}
          </article>
        ))}
      </div>

      {!summary && !error ? <p className="mt-3 text-sm text-muted">Loading charts...</p> : null}

      {summary ? (
        <div className="mt-3 grid min-h-0 flex-1 grid-cols-2 grid-rows-[minmax(0,1.55fr)_minmax(0,1fr)] gap-2">
          <PieChart
            title="Account credentials"
            slices={withColors(summary.charts.accountCredentials, credentialColors, '#1f4e79')}
            emptyLabel="No managed accounts to chart yet."
          />
          <PieChart
            title="Session status"
            slices={withColors(summary.charts.sessionStatuses, sessionColors, '#1f4e79')}
            emptyLabel="No privileged sessions to chart yet."
          />
          <BarChart
            title="Sessions in the last 7 days"
            bars={summary.charts.sessionsByDay.map((day) => ({
              ...day,
              label: dayLabel(day.label),
            }))}
            emptyLabel="No sessions were started in the last 7 days."
          />
          <BarChart
            title="Enabled users by role"
            bars={summary.charts.usersByRole.map((role) => ({
              ...role,
              label: role.key === 'administrator' ? 'Admin' : role.label,
            }))}
            emptyLabel="No enabled users to chart yet."
            color="#2b6a8a"
          />
        </div>
      ) : null}
    </section>
  )
}
