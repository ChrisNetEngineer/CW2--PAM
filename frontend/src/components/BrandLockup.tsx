export function BrandLockup({ compact = false }: { compact?: boolean }) {
  return (
    <div className="flex items-center gap-3">
      <span
        aria-hidden="true"
        className="inline-flex h-10 w-10 items-center justify-center rounded-xl bg-brand text-white shadow-sm"
      >
        <svg viewBox="0 0 24 24" className="h-5 w-5" fill="none">
          <path
            d="M7.5 11V8.8A4.5 4.5 0 0 1 12 4.3a4.5 4.5 0 0 1 4.5 4.5V11"
            stroke="currentColor"
            strokeWidth="1.8"
            strokeLinecap="round"
          />
          <rect
            x="5.5"
            y="11"
            width="13"
            height="8.5"
            rx="2"
            stroke="currentColor"
            strokeWidth="1.8"
          />
        </svg>
      </span>
      <h1 className="min-w-0 text-sm font-semibold tracking-[0.08em] text-ink uppercase sm:text-base">
        {compact ? (
          'PAM'
        ) : (
          <>
            <span className="sm:hidden">PAM</span>
            <span className="hidden sm:inline">Privileged Access Management</span>
          </>
        )}
      </h1>
    </div>
  )
}
