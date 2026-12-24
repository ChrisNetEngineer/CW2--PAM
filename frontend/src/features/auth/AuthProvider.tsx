import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from 'react'
import { fetchCurrentUser, type SessionUser } from '@/lib/api'
import { logout as logoutRequest } from '@/lib/auth'

type AuthContextValue = {
  user: SessionUser | null
  loading: boolean
  refresh: () => Promise<SessionUser | null>
  logout: () => Promise<string | null>
}

const AuthContext = createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<SessionUser | null>(null)
  const [loading, setLoading] = useState(true)
  const requestId = useRef(0)

  async function refresh() {
    const id = ++requestId.current
    const current = await fetchCurrentUser()
    if (id === requestId.current) {
      setUser(current)
    }
    return current
  }

  async function logout() {
    if (!user) {
      setUser(null)
      return null
    }

    const message = await logoutRequest(user.csrfToken)
    if (message) {
      return message
    }

    requestId.current += 1
    setUser(null)
    return null
  }

  useEffect(() => {
    let active = true
    const id = ++requestId.current
    fetchCurrentUser()
      .then((current) => {
        if (active && id === requestId.current) {
          setUser(current)
        }
      })
      .catch(() => {
        if (active && id === requestId.current) {
          setUser(null)
        }
      })
      .finally(() => {
        if (active) {
          setLoading(false)
        }
      })
    return () => {
      active = false
    }
  }, [])

  return <AuthContext.Provider value={{ user, loading, refresh, logout }}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthContextValue {
  const value = useContext(AuthContext)
  if (!value) {
    throw new Error('useAuth must be used within AuthProvider.')
  }
  return value
}
