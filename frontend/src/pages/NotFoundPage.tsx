import { Link } from 'react-router'

export function NotFoundPage() {
  return (
    <section className="w-full rounded-xl border border-line bg-panel p-8 shadow-sm">
      <h2 className="text-2xl font-semibold tracking-tight">Page not found</h2>
      <p className="mt-3 text-sm leading-6 text-muted">
        The requested console page does not exist.
      </p>
      <Link
        to="/login"
        className="mt-6 inline-flex rounded-md bg-brand px-4 py-2 text-sm font-medium text-white hover:bg-brand-strong focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand"
      >
        Return to sign in
      </Link>
    </section>
  )
}
