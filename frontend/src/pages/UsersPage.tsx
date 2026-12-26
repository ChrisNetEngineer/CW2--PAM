import { type FormEvent, useEffect, useState } from 'react'
import { ActionMenu } from '@/components/ActionMenu'
import { RefreshButton } from '@/components/RefreshButton'
import { useAuth } from '@/features/auth/AuthProvider'
import { RolePicker } from '@/features/users/RolePicker'
import {
  createRole,
  createUser,
  deleteUser,
  fetchRoles,
  fetchUsers,
  resetUserMfa,
  updateUser,
  type ManagedUser,
  type RoleOption,
} from '@/lib/api'

function RoleAdder({ onAddRole }: { onAddRole: (name: string) => Promise<void> }) {
  const [open, setOpen] = useState(false)
  const [name, setName] = useState('')
  const [adding, setAdding] = useState(false)

  if (!open) {
    return (
      <button
        type="button"
        onClick={() => setOpen(true)}
        className="rounded-md border border-line px-3 py-2 text-sm font-medium hover:bg-slate-100"
      >
        Add Role
      </button>
    )
  }

  return (
    <form
      className="flex flex-wrap items-center gap-2"
      onSubmit={(event) => {
        event.preventDefault()
        const trimmed = name.trim()
        if (!trimmed) {
          return
        }
        setAdding(true)
        void onAddRole(trimmed)
          .then(() => {
            setName('')
            setOpen(false)
          })
          .finally(() => setAdding(false))
      }}
    >
      <input
        value={name}
        onChange={(event) => setName(event.target.value)}
        aria-label="New role"
        className="w-32 rounded-md border border-line px-3 py-2 text-sm"
      />
      <button
        type="submit"
        disabled={adding}
        className="rounded-md bg-brand px-3 py-2 text-sm font-medium text-white disabled:opacity-70"
      >
        {adding ? 'Adding...' : 'Add Role'}
      </button>
    </form>
  )
}

export function UsersPage() {
  const { user } = useAuth()
  const [users, setUsers] = useState<ManagedUser[]>([])
  const [roles, setRoles] = useState<RoleOption[]>([])
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(5)
  const [total, setTotal] = useState(0)
  const [username, setUsername] = useState('')
  const [displayName, setDisplayName] = useState('')
  const [role, setRole] = useState('IT')
  const [initialPassword, setInitialPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [refreshing, setRefreshing] = useState(false)
  const [tab, setTab] = useState<'view' | 'add'>('view')

  const pageCount = Math.max(1, Math.ceil(total / pageSize))

  async function reload(nextPage = page) {
    const [nextUsers, nextRoles] = await Promise.all([fetchUsers(nextPage), fetchRoles()])
    setUsers(nextUsers.items)
    setPage(nextUsers.page)
    setPageSize(nextUsers.pageSize)
    setTotal(nextUsers.total)
    setRoles(nextRoles)
  }

  useEffect(() => {
    document.title = 'Users'
  }, [])

  useEffect(() => {
    reload().catch((caught: unknown) => {
      setError(caught instanceof Error ? caught.message : 'Unable to load users.')
    })
  }, [])

  async function handleAddRole(name: string) {
    if (!user) {
      throw new Error('Sign in is required.')
    }
    const created = await createRole(user.csrfToken, name)
    setRoles((current) => {
      if (current.some((item) => item.id === created.id)) {
        return current
      }
      return [...current, created].sort((left, right) => left.name.localeCompare(right.name))
    })
    return created.name
  }

  async function handleCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!user) {
      return
    }

    setError(null)

    const nextUsername = username.trim()
    const nextDisplayName = displayName.trim()
    if (!/^[a-z0-9._-]{3,64}$/i.test(nextUsername)) {
      setError('Username must be 3 to 64 characters and use only letters, numbers, dots, underscores, or hyphens.')
      return
    }
    if (nextDisplayName.length < 1 || nextDisplayName.length > 128) {
      setError('Enter a display name.')
      return
    }
    if (!roles.some((item) => item.name.toLowerCase() === role.trim().toLowerCase())) {
      setError('Select a role from the list, or add the role first.')
      return
    }
    if (initialPassword.length < 15 || initialPassword.length > 256) {
      setError('Initial password must be at least 15 characters.')
      return
    }

    setSaving(true)
    try {
      await createUser(user.csrfToken, {
        username: nextUsername,
        displayName: nextDisplayName,
        role,
        initialPassword,
      })
      setUsername('')
      setDisplayName('')
      setInitialPassword('')
      await reload(1)
      setTab('view')
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to create the user.')
    } finally {
      setSaving(false)
    }
  }

  async function handleRoleChange(target: ManagedUser, nextRole: string) {
    if (!user || nextRole === target.role) {
      return
    }
    setError(null)
    try {
      await updateUser(user.csrfToken, target.id, { role: nextRole })
      await reload()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to update the user.')
    }
  }

  async function handleEnabledChange(target: ManagedUser) {
    if (!user) {
      return
    }
    setError(null)
    try {
      await updateUser(user.csrfToken, target.id, { enabled: !target.enabled })
      await reload()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to update the user.')
    }
  }

  async function handleMfaReset(target: ManagedUser) {
    if (!user) {
      return
    }
    if (!window.confirm(`Reset the authenticator for ${target.displayName}? They will set it up again the next time they sign in.`)) {
      return
    }
    setError(null)
    try {
      await resetUserMfa(user.csrfToken, target.id)
      await reload()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to reset the authenticator.')
    }
  }

  async function handleDelete(target: ManagedUser) {
    if (!user) {
      return
    }
    if (!window.confirm(`Delete ${target.displayName}? This cannot be undone.`)) {
      return
    }
    setError(null)
    try {
      await deleteUser(user.csrfToken, target.id)
      const nextPage = users.length === 1 && page > 1 ? page - 1 : page
      await reload(nextPage)
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to delete the user.')
    }
  }

  return (
    <section className="w-full">
      <div>
        <p className="text-base font-medium text-brand">Administration</p>
        <h2 className="mt-2 text-4xl font-semibold tracking-tight">Users</h2>
        <p className="mt-3 text-lg text-muted">Create accounts, assign roles, and enable, disable, or delete access.</p>
      </div>

      <div className="mt-6 flex flex-wrap items-center justify-between gap-3">
        <div role="tablist" aria-label="User management" className="flex gap-2">
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'view'}
            onClick={() => setTab('view')}
            className={`rounded-md px-4 py-2 text-sm font-medium ${
              tab === 'view' ? 'bg-brand text-white' : 'border border-line bg-panel text-ink hover:bg-slate-100'
            }`}
          >
            View users
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'add'}
            onClick={() => setTab('add')}
            className={`rounded-md px-4 py-2 text-sm font-medium ${
              tab === 'add' ? 'bg-brand text-white' : 'border border-line bg-panel text-ink hover:bg-slate-100'
            }`}
          >
            Add user
          </button>
        </div>
        <RefreshButton
          refreshing={refreshing}
          onRefresh={() => {
            setRefreshing(true)
            setError(null)
            void reload()
              .catch((caught: unknown) => {
                setError(caught instanceof Error ? caught.message : 'Unable to load users.')
              })
              .finally(() => {
                setRefreshing(false)
              })
          }}
        />
      </div>

      {error ? (
        <p role="alert" className="mt-6 rounded-md border border-line bg-panel px-4 py-3 text-base">
          {error}
        </p>
      ) : null}

      {tab === 'add' ? (
        <form className="mt-6 rounded-xl border border-line bg-panel p-6 shadow-sm" onSubmit={handleCreate}>
          <h3 className="text-xl font-semibold">Create user</h3>
          <div className="mt-5 grid gap-4 md:grid-cols-2">
            <label className="block text-sm font-medium">
              Username
              <input
                value={username}
                onChange={(event) => setUsername(event.target.value)}
                className="mt-2 w-full rounded-md border border-line px-3 py-2 text-base"
                autoCapitalize="none"
                spellCheck={false}
              />
              <span className="mt-1 block text-sm font-normal text-muted">
                3 to 64 characters. Letters, numbers, dots, underscores, and hyphens only.
              </span>
            </label>
            <label className="block text-sm font-medium">
              Display name
              <input
                value={displayName}
                onChange={(event) => setDisplayName(event.target.value)}
                className="mt-2 w-full rounded-md border border-line px-3 py-2 text-base"
              />
            </label>
            <label className="block text-sm font-medium">
              Initial password
              <input
                type="password"
                value={initialPassword}
                onChange={(event) => setInitialPassword(event.target.value)}
                className="mt-2 w-full rounded-md border border-line px-3 py-2 text-base"
                autoComplete="new-password"
              />
              <span className="mt-1 block text-sm font-normal text-muted">At least 15 characters.</span>
            </label>
            <div>
              <label htmlFor="create-role" className="block text-sm font-medium">
                Role
              </label>
              <div className="mt-2">
                <RolePicker
                  id="create-role"
                  roles={roles}
                  value={role}
                  onChange={setRole}
                  onAddRole={handleAddRole}
                />
              </div>
            </div>
          </div>
          <button
            type="submit"
            disabled={saving}
            className="mt-5 rounded-md bg-brand px-4 py-2 text-sm font-medium text-white hover:bg-brand-strong disabled:opacity-70"
          >
            {saving ? 'Creating...' : 'Create user'}
          </button>
        </form>
      ) : (
        <div className="mt-6 overflow-x-auto rounded-xl border border-line bg-panel shadow-sm">
          <table className="min-w-full text-left text-sm">
            <thead className="border-b border-line text-muted">
              <tr>
                <th className="px-4 py-3 font-medium">User</th>
                <th className="px-4 py-3 font-medium">Role</th>
                <th className="px-4 py-3 font-medium">Status</th>
                <th className="px-4 py-3 font-medium">Action</th>
              </tr>
            </thead>
            <tbody>
              {users.map((item) => (
                <tr key={item.id} className="border-b border-line last:border-b-0">
                  <td className="px-4 py-4">
                    <p className="font-medium">{item.displayName}</p>
                    <p className="text-muted">{item.username}</p>
                  </td>
                  <td className="px-4 py-4">
                    <div className="flex flex-wrap items-center gap-2">
                      <select
                        aria-label={`Role for ${item.displayName}`}
                        value={item.role}
                        onChange={(event) => {
                          void handleRoleChange(item, event.target.value)
                        }}
                        className="rounded-md border border-line bg-white px-3 py-2 text-sm"
                      >
                        {roles.map((option) => (
                          <option key={option.id} value={option.name}>
                            {option.name}
                          </option>
                        ))}
                      </select>
                      <RoleAdder
                        onAddRole={async (name) => {
                          const createdName = await handleAddRole(name)
                          await handleRoleChange(item, createdName)
                        }}
                      />
                    </div>
                  </td>
                  <td className="px-4 py-4">{item.enabled ? 'Enabled' : 'Disabled'}</td>
                  <td className="px-4 py-4">
                    <ActionMenu
                      label={`Actions for ${item.displayName}`}
                      items={[
                        {
                          label: item.enabled ? 'Disable' : 'Enable',
                          disabled: item.id === user?.id,
                          onSelect: () => {
                            void handleEnabledChange(item)
                          },
                        },
                        {
                          label: 'Reset authenticator',
                          disabled: item.id === user?.id,
                          onSelect: () => {
                            void handleMfaReset(item)
                          },
                        },
                        {
                          label: 'Delete',
                          danger: true,
                          disabled: item.id === user?.id,
                          onSelect: () => {
                            void handleDelete(item)
                          },
                        },
                      ]}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="flex items-center justify-between gap-3 border-t border-line px-4 py-3">
            <p className="text-sm text-muted">
              Page {page} of {pageCount}
            </p>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => {
                  void reload(page - 1).catch((caught: unknown) => {
                    setError(caught instanceof Error ? caught.message : 'Unable to load users.')
                  })
                }}
                className="rounded-md border border-line px-3 py-2 text-sm font-medium hover:bg-slate-100 disabled:opacity-50"
              >
                Previous page
              </button>
              <button
                type="button"
                disabled={page >= pageCount}
                onClick={() => {
                  void reload(page + 1).catch((caught: unknown) => {
                    setError(caught instanceof Error ? caught.message : 'Unable to load users.')
                  })
                }}
                className="rounded-md border border-line px-3 py-2 text-sm font-medium hover:bg-slate-100 disabled:opacity-50"
              >
                Next page
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  )
}
