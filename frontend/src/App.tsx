import { Navigate, Route, Routes } from 'react-router'
import { AppLayout } from '@/components/AppLayout'
import { AuthLayout } from '@/components/AuthLayout'
import { AuthProvider, useAuth } from '@/features/auth/AuthProvider'
import { RequireAdmin } from '@/features/auth/RequireAdmin'
import { RequireAuth } from '@/features/auth/RequireAuth'
import { AccountsPage } from '@/pages/AccountsPage'
import { AuditPage } from '@/pages/AuditPage'
import { DashboardPage } from '@/pages/DashboardPage'
import { LoginPage } from '@/pages/LoginPage'
import { NotFoundPage } from '@/pages/NotFoundPage'
import { PasswordPolicyPage } from '@/pages/PasswordPolicyPage'
import { SafesPage } from '@/pages/SafesPage'
import { SessionPage } from '@/pages/SessionPage'
import { SessionsPage } from '@/pages/SessionsPage'
import { TargetsPage } from '@/pages/TargetsPage'
import { UsersPage } from '@/pages/UsersPage'

function HomeRedirect() {
  const { user, loading } = useAuth()

  if (loading) {
    return <p className="px-6 py-8 text-lg text-muted">Checking your session...</p>
  }

  if (!user) {
    return <Navigate to="/login" replace />
  }

  return <Navigate to={user.role === 'administrator' ? '/dashboard' : '/accounts'} replace />
}

export default function App() {
  return (
    <AuthProvider>
      <Routes>
        <Route path="/" element={<HomeRedirect />} />
        <Route element={<AuthLayout />}>
          <Route path="login" element={<LoginPage />} />
        </Route>
        <Route element={<RequireAuth />}>
          <Route element={<AppLayout />}>
            <Route path="accounts" element={<AccountsPage />} />
            <Route path="session" element={<SessionPage />} />
            <Route element={<RequireAdmin />}>
              <Route path="dashboard" element={<DashboardPage />} />
              <Route path="safes" element={<SafesPage />} />
              <Route path="targets" element={<TargetsPage />} />
              <Route path="users" element={<UsersPage />} />
              <Route path="password-policy" element={<PasswordPolicyPage />} />
              <Route path="sessions" element={<SessionsPage />} />
              <Route path="audit" element={<AuditPage />} />
            </Route>
          </Route>
        </Route>
        <Route path="*" element={<NotFoundPage />} />
      </Routes>
    </AuthProvider>
  )
}
