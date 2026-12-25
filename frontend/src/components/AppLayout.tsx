import { useEffect, useState, type ReactNode } from 'react'
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router'
import { BrandLockup } from '@/components/BrandLockup'
import { useAuth } from '@/features/auth/AuthProvider'

type NavIconName = 'dashboard' | 'accounts' | 'safes' | 'targets' | 'users' | 'policy' | 'sessions' | 'audit'

type NavItem = {
  to: string
  label: string
  icon: NavIconName
}

type NavGroup = {
  label?: string
  items: NavItem[]
}

const adminNav: NavGroup[] = [
  { items: [{ to: '/dashboard', label: 'Dashboard', icon: 'dashboard' }] },
  {
    label: 'Inventory',
    items: [
      { to: '/accounts', label: 'Accounts', icon: 'accounts' },
      { to: '/safes', label: 'Safes', icon: 'safes' },
      { to: '/targets', label: 'Targets', icon: 'targets' },
      { to: '/password-policy', label: 'Password policy', icon: 'policy' },
    ],
  },
  {
    label: 'People',
    items: [{ to: '/users', label: 'Users', icon: 'users' }],
  },
  {
    label: 'Activity',
    items: [
      { to: '/sessions', label: 'Sessions', icon: 'sessions' },
      { to: '/audit', label: 'Audit', icon: 'audit' },
    ],
  },
]

function NavIcon({ name }: { name: NavIconName }) {
  const paths: Record<NavIconName, ReactNode> = {
    dashboard: (
      <>
        <rect x="3.5" y="3.5" width="7" height="7" rx="1.5" />
        <rect x="13.5" y="3.5" width="7" height="7" rx="1.5" />
        <rect x="3.5" y="13.5" width="7" height="7" rx="1.5" />
        <rect x="13.5" y="13.5" width="7" height="7" rx="1.5" />
      </>
    ),
    accounts: (
      <>
        <circle cx="8.2" cy="12" r="3.1" />
        <path d="M11.2 12H20" />
        <path d="M16.6 12v2.6" />
        <path d="M19.2 12v1.8" />
      </>
    ),
    safes: (
      <>
        <rect x="4" y="4.5" width="16" height="15" rx="2" />
        <rect x="8.2" y="8.2" width="7.6" height="7.6" rx="1.2" />
        <circle cx="12" cy="12" r="1.3" />
      </>
    ),
    targets: (
      <>
        <rect x="3.5" y="5" width="17" height="11.5" rx="1.8" />
        <path d="M8 19.5h8" />
        <path d="M12 16.5v3" />
      </>
    ),
    policy: (
      <>
        <rect x="5" y="11" width="14" height="9" rx="1.8" />
        <path d="M8 11V8.2a4 4 0 0 1 8 0V11" />
        <path d="M12 14.2v2.4" />
      </>
    ),
    users: (
      <>
        <circle cx="9" cy="8.5" r="2.5" />
        <path d="M4.4 17.4c.6-2.5 2.3-3.8 4.6-3.8s4 1.3 4.6 3.8" />
        <circle cx="16.2" cy="9.2" r="2" />
        <path d="M15.2 13.8c1.7.2 3 1.3 3.5 3.2" />
      </>
    ),
    sessions: (
      <>
        <circle cx="12" cy="12" r="8" />
        <path d="M12 8v4.2l2.6 1.6" />
      </>
    ),
    audit: (
      <>
        <path d="M8 4.5h8.5A1.5 1.5 0 0 1 18 6v13.5H8A1.5 1.5 0 0 1 6.5 18V6A1.5 1.5 0 0 1 8 4.5Z" />
        <path d="M9.5 9h6" />
        <path d="M9.5 12.5h6" />
        <path d="M9.5 16h4" />
      </>
    ),
  }

  return (
    <svg viewBox="0 0 24 24" className="h-[18px] w-[18px] shrink-0" fill="none" aria-hidden="true">
      <g stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
        {paths[name]}
      </g>
    </svg>
  )
}

function navLinkClass(isActive: boolean) {
  return [
    'flex items-center gap-3 rounded-xl px-3 py-2 text-sm font-medium transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand',
    isActive ? 'bg-white text-brand shadow-sm ring-1 ring-black/5' : 'text-slate-600 hover:bg-white/80 hover:text-ink',
  ].join(' ')
}

function AdminNav({ onNavigate }: { onNavigate?: () => void }) {
  return (
    <nav aria-label="Primary" className="flex flex-col gap-4">
      {adminNav.map((group) => (
        <div key={group.label ?? group.items[0]?.to}>
          {group.label ? (
            <p className="px-3 text-[11px] font-semibold tracking-[0.14em] text-muted uppercase">{group.label}</p>
          ) : null}
          <div className={`flex flex-col gap-0.5 ${group.label ? 'mt-1.5' : ''}`}>
            {group.items.map((item) => (
              <NavLink key={item.to} to={item.to} className={({ isActive }) => navLinkClass(isActive)} onClick={onNavigate}>
                <NavIcon name={item.icon} />
                {item.label}
              </NavLink>
            ))}
          </div>
        </div>
      ))}
    </nav>
  )
}

function SidebarFooter({
  displayName,
  username,
  loggingOut,
  error,
  onLogout,
  showLogout = true,
}: {
  displayName: string
  username: string
  loggingOut: boolean
  error: string | null
  onLogout: () => void
  showLogout?: boolean
}) {
  const initial = displayName.trim().charAt(0).toUpperCase() || 'A'

  return (
    <div className="border-t border-line/80 pt-3">
      <div className="flex items-center gap-2 rounded-xl bg-white px-2.5 py-2 ring-1 ring-black/5">
        <span
          aria-hidden="true"
          className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-brand/10 text-sm font-semibold text-brand"
        >
          {initial}
        </span>
        <div className="min-w-0 flex-1">
          <p className="truncate text-sm font-medium text-ink">{displayName}</p>
          <p className="truncate text-xs text-muted">@{username}</p>
        </div>
        {showLogout ? (
          <button
            type="button"
            onClick={onLogout}
            disabled={loggingOut}
            className="shrink-0 rounded-lg px-2 py-1.5 text-xs font-medium text-slate-600 hover:bg-slate-50 hover:text-ink focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand disabled:cursor-not-allowed disabled:opacity-70"
          >
            {loggingOut ? '...' : 'Log out'}
          </button>
        ) : null}
      </div>
      {error ? (
        <p role="alert" className="mt-2 text-sm text-ink">
          {error}
        </p>
      ) : null}
    </div>
  )
}

export function AppLayout() {
  const navigate = useNavigate()
  const location = useLocation()
  const { user, logout } = useAuth()
  const administrator = user?.role === 'administrator'
  const sessionPage = location.pathname === '/session'
  const dashboardPage = location.pathname === '/dashboard'
  const [loggingOut, setLoggingOut] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [menuOpen, setMenuOpen] = useState(false)

  useEffect(() => {
    setMenuOpen(false)
  }, [location.pathname])

  async function handleLogout() {
    setError(null)
    setLoggingOut(true)
    try {
      const message = await logout()
      if (message) {
        setError(message)
        return
      }
      await navigate('/login', { replace: true })
    } catch {
      setError('Sign-out is currently unavailable. Try again later.')
    } finally {
      setLoggingOut(false)
    }
  }

  const logoutButton = (
    <button
      type="button"
      onClick={() => {
        void handleLogout()
      }}
      disabled={loggingOut}
      className="shrink-0 rounded-full border border-line px-3 py-2 text-sm font-medium text-ink hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand disabled:cursor-not-allowed disabled:opacity-70"
    >
      {loggingOut ? 'Logging out...' : 'Log out'}
    </button>
  )

  if (administrator && !sessionPage) {
    return (
      <div className={`flex bg-white ${dashboardPage ? 'h-dvh overflow-hidden' : 'min-h-screen'}`}>
        <aside className="sticky top-0 hidden h-dvh w-64 shrink-0 flex-col border-r border-line bg-[#f5f7fa] px-3 py-4 md:flex">
          <div className="px-2">
            <BrandLockup compact />
          </div>
          <div className="sidebar-scroll mt-5 min-h-0 flex-1 overflow-y-auto px-1">
            <AdminNav />
          </div>
          <div className="mt-3 px-1">
            <SidebarFooter
              displayName={user?.displayName ?? 'Administrator'}
              username={user?.username ?? 'admin'}
              loggingOut={loggingOut}
              error={error}
              onLogout={() => {
                void handleLogout()
              }}
            />
          </div>
        </aside>
        <div className={`flex min-w-0 flex-1 flex-col ${dashboardPage ? 'min-h-0 overflow-hidden' : ''}`}>
          <header className="border-b border-line bg-white md:hidden">
            <div className="flex items-center justify-between gap-3 px-4 py-4">
              <BrandLockup />
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  aria-expanded={menuOpen}
                  aria-controls="admin-menu"
                  onClick={() => setMenuOpen((open) => !open)}
                  className="inline-flex items-center gap-2 rounded-full border border-line px-3 py-2 text-sm font-medium text-ink hover:bg-slate-50"
                >
                  <svg viewBox="0 0 24 24" className="h-4 w-4" fill="none" aria-hidden="true">
                    {menuOpen ? (
                      <path d="M6 6l12 12M18 6 6 18" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
                    ) : (
                      <>
                        <path d="M5 7h14" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
                        <path d="M5 12h14" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
                        <path d="M5 17h14" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
                      </>
                    )}
                  </svg>
                  {menuOpen ? 'Close' : 'Menu'}
                </button>
                {logoutButton}
              </div>
            </div>
            {menuOpen ? (
              <div id="admin-menu" className="border-t border-line bg-[#f5f7fa] px-4 py-4">
                <AdminNav
                  onNavigate={() => {
                    setMenuOpen(false)
                  }}
                />
                <div className="mt-5">
                  <SidebarFooter
                    displayName={user?.displayName ?? 'Administrator'}
                    username={user?.username ?? 'admin'}
                    loggingOut={loggingOut}
                    error={null}
                    showLogout={false}
                    onLogout={() => {
                      void handleLogout()
                    }}
                  />
                </div>
              </div>
            ) : null}
            {error ? (
              <p role="alert" className="px-4 pb-4 text-sm text-ink">
                {error}
              </p>
            ) : null}
          </header>
          <main
            className={`mx-auto flex w-full flex-1 ${
              dashboardPage
                ? 'min-h-0 max-w-none overflow-hidden px-3 py-3 sm:px-4 sm:py-4'
                : 'max-w-5xl px-4 py-6 sm:px-6 sm:py-8'
            }`}
          >
            <Outlet />
          </main>
        </div>
      </div>
    )
  }

  return (
    <div className={`flex flex-col bg-white ${sessionPage ? 'h-dvh overflow-hidden' : 'min-h-screen'}`}>
      <header className="border-b border-line bg-white">
        <div className="mx-auto flex w-full max-w-5xl items-center justify-between gap-3 px-4 py-4 sm:px-6">
          <BrandLockup />
          {logoutButton}
        </div>
        {error ? (
          <p role="alert" className="mx-auto w-full max-w-5xl px-4 pb-4 text-sm text-ink sm:px-6">
            {error}
          </p>
        ) : null}
      </header>
      <main
        className={`mx-auto flex w-full max-w-5xl flex-1 px-4 sm:px-6 ${
          sessionPage ? 'min-h-0 overflow-hidden py-3' : 'py-6 sm:py-8'
        }`}
      >
        <Outlet />
      </main>
    </div>
  )
}
