type BarItem = {
  key: string
  label: string
  value: number
}

export function BarChart({
  title,
  bars,
  emptyLabel,
  color = '#1f4e79',
}: {
  title: string
  bars: BarItem[]
  emptyLabel: string
  color?: string
}) {
  const max = Math.max(0, ...bars.map((bar) => bar.value))
  const total = bars.reduce((sum, bar) => sum + bar.value, 0)

  return (
    <article className="flex h-full min-h-0 flex-col rounded-xl border border-line bg-panel p-3 shadow-sm">
      <h3 className="shrink-0 text-base font-semibold">{title}</h3>
      {total === 0 ? (
        <p className="mt-4 text-sm text-muted">{emptyLabel}</p>
      ) : (
        <div className="mt-2 flex min-h-0 flex-1 items-stretch gap-1.5 sm:gap-2" role="img" aria-label={title}>
          {bars.map((bar) => {
            const height = max === 0 ? 0 : Math.max(bar.value === 0 ? 0 : 8, Math.round((bar.value / max) * 100))
            return (
              <div key={bar.key} className="flex min-h-0 min-w-0 flex-1 flex-col items-center">
                <p className="shrink-0 text-xs font-medium text-ink">{bar.value}</p>
                <div className="mt-1 flex min-h-0 w-full flex-1 items-end justify-center">
                  <div
                    className="w-full max-w-8 rounded-t-md"
                    style={{ height: `${height}%`, backgroundColor: bar.value === 0 ? '#e6ebf0' : color }}
                    title={`${bar.label}: ${bar.value}`}
                  />
                </div>
                <p className="mt-1 w-full truncate text-center text-[11px] text-muted sm:text-xs" title={bar.label}>
                  {bar.label}
                </p>
              </div>
            )
          })}
        </div>
      )}
    </article>
  )
}
