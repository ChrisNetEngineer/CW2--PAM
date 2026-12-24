import { Navigate, Outlet } from 'react-router'
import { useAuth } from '@/features/auth/AuthProvider'

export function RequireAdmin() {
  const { user } = useAuth()

  if (user?.role !== 'administrator') {
    return <Navigate to="/accounts" replace />
  }

  return <Outlet />
}
