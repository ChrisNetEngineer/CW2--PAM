type PieSlice = {
  key: string
  label: string
  value: number
  color: string
}

function polar(cx: number, cy: number, radius: number, angle: number): [number, number] {
  const radians = ((angle - 90) * Math.PI) / 180
  return [cx + radius * Math.cos(radians), cy + radius * Math.sin(radians)]
}

function donutSlice(cx: number, cy: number, outer: number, inner: number, start: number, end: number): string {
  const large = end - start > 180 ? 1 : 0
  const [x1, y1] = polar(cx, cy, outer, start)
  const [x2, y2] = polar(cx, cy, outer, end)
  const [x3, y3] = polar(cx, cy, inner, end)
  const [x4, y4] = polar(cx, cy, inner, start)
  return `M ${x1} ${y1} A ${outer} ${outer} 0 ${large} 1 ${x2} ${y2} L ${x3} ${y3} A ${inner} ${inner} 0 ${large} 0 ${x4} ${y4} Z`
}

export function PieChart({
  title,
  slices,
  emptyLabel,
}: {
  title: string
  slices: PieSlice[]
  emptyLabel: string
}) {
  const total = slices.reduce((sum, slice) => sum + slice.value, 0)
  const visible = slices.filter((slice) => slice.value > 0)
  const arcs = visible.map((slice, index) => {
    const start = visible.slice(0, index).reduce((sum, item) => sum + (item.value / total) * 360, 0)
    const sweep = (slice.value / total) * 360
    return { ...slice, start, end: start + sweep }
  })

  return (
    <article className="flex h-full min-h-0 flex-col rounded-xl border border-line bg-panel p-2 shadow-sm">
      <h3 className="shrink-0 text-base font-semibold">{title}</h3>
      {total === 0 ? (
        <p className="mt-4 text-sm text-muted">{emptyLabel}</p>
      ) : (
        <div className="mt-1 flex min-h-0 flex-1 flex-col items-center justify-center gap-2 sm:flex-row sm:items-center sm:justify-center sm:gap-3">
          <div className="flex h-36 w-36 shrink-0 items-center justify-center sm:aspect-square sm:h-[min(100%,13.5rem)] sm:w-auto">
            <svg
              viewBox="0 0 160 160"
              className="aspect-square h-full w-full"
              role="img"
              aria-label={`${title}: ${total} total`}
            >
              {visible.length === 1 ? (
                <>
                  <circle cx="80" cy="80" r="72" fill={visible[0]?.color} />
                  <circle cx="80" cy="80" r="46" fill="#ffffff" />
                </>
              ) : (
                arcs.map((slice) => (
                  <path key={slice.key} d={donutSlice(80, 80, 72, 46, slice.start, slice.end)} fill={slice.color} />
                ))
              )}
              <text x="80" y="86" textAnchor="middle" className="fill-ink text-[28px] font-semibold">
                {total}
              </text>
            </svg>
          </div>
          <ul className="grid w-full shrink-0 grid-cols-1 gap-y-1 sm:flex sm:w-[8.75rem] sm:flex-col sm:justify-center sm:gap-2">
            {slices.map((slice) => (
              <li key={slice.key} className="flex items-center justify-between gap-1.5 text-xs sm:text-sm">
                <span className="flex min-w-0 items-center gap-1.5">
                  <span className="h-2.5 w-2.5 shrink-0 rounded-full" style={{ backgroundColor: slice.color }} />
                  <span className="truncate text-ink">{slice.label}</span>
                </span>
                <span className="shrink-0 font-medium text-ink">
                  {slice.value}
                  <span className="ml-1 text-muted">{`${Math.round((slice.value / total) * 100)}%`}</span>
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </article>
  )
}
