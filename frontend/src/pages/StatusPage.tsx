export function StatusPage() {
  return (
    <section className="w-full rounded-xl border border-line bg-panel p-8 shadow-sm">
      <h2 className="text-2xl font-semibold tracking-tight">Application status</h2>
      <p className="mt-3 max-w-2xl text-sm leading-6 text-muted">
        This page confirms that client-side routing is working. Backend health
        checks will appear here after the Express API is added.
      </p>
      <dl className="mt-6 grid gap-4 sm:grid-cols-2">
        <div className="rounded-lg border border-line bg-canvas p-4">
          <dt className="text-xs font-semibold tracking-wide text-muted uppercase">
            Frontend
          </dt>
          <dd className="mt-1 text-base font-medium">Vite React shell running</dd>
        </div>
        <div className="rounded-lg border border-line bg-canvas p-4">
          <dt className="text-xs font-semibold tracking-wide text-muted uppercase">
            Backend API
          </dt>
          <dd className="mt-1 text-base font-medium">Not connected yet</dd>
        </div>
      </dl>
    </section>
  )
}
