import { Navigate, Outlet } from 'react-router'
import { useAuth } from '@/features/auth/AuthProvider'

export function RequireAuth() {
  const { user, loading } = useAuth()

  if (loading) {
    return (
      <main className="mx-auto flex min-h-screen w-full max-w-6xl items-center px-6">
        <p className="text-lg text-muted">Checking your session...</p>
      </main>
    )
  }

  if (!user) {
    return <Navigate to="/login" replace />
  }

  return <Outlet />
}
