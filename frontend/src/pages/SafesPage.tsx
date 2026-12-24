import { type FormEvent, useEffect, useState } from 'react'
import { ActionMenu } from '@/components/ActionMenu'
import { RefreshButton } from '@/components/RefreshButton'
import { useAuth } from '@/features/auth/AuthProvider'
import {
  createSafe,
  deleteSafe,
  fetchAssignableUsers,
  fetchRoles,
  fetchSafeMembers,
  fetchSafeRoleGrants,
  fetchSafes,
  removeSafeMember,
  removeSafeRoleGrant,
  saveSafeMember,
  saveSafeRoleGrant,
  type AssignableUser,
  type RoleOption,
  type SafeMember,
  type SafePermissions,
  type SafeRoleGrant,
  type SafeSummary,
} from '@/lib/api'

const emptyPermissions: SafePermissions = { see: true, showPassword: false, connect: false }

function permissionLabel(allowed: boolean): string {
  return allowed ? 'Yes' : 'No'
}

export function SafesPage() {
  const { user } = useAuth()
  const administrator = user?.role === 'administrator'
  const [safes, setSafes] = useState<SafeSummary[]>([])
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(5)
  const [total, setTotal] = useState(0)
  const [tab, setTab] = useState<'view' | 'create'>('view')
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [selectedSafe, setSelectedSafe] = useState<SafeSummary | null>(null)
  const [members, setMembers] = useState<SafeMember[]>([])
  const [assignableUsers, setAssignableUsers] = useState<AssignableUser[]>([])
  const [assignUserId, setAssignUserId] = useState('')
  const [assignPermissions, setAssignPermissions] = useState<SafePermissions>(emptyPermissions)
  const [assignTab, setAssignTab] = useState<'users' | 'roles'>('users')
  const [roles, setRoles] = useState<RoleOption[]>([])
  const [roleGrants, setRoleGrants] = useState<SafeRoleGrant[]>([])
  const [assignRoleId, setAssignRoleId] = useState('')
  const [rolePermissions, setRolePermissions] = useState<SafePermissions>(emptyPermissions)
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [refreshing, setRefreshing] = useState(false)

  const pageCount = Math.max(1, Math.ceil(total / pageSize))

  async function reload(nextPage = page) {
    const nextSafes = await fetchSafes(nextPage)
    setSafes(nextSafes.items)
    setPage(nextSafes.page)
    setPageSize(nextSafes.pageSize)
    setTotal(nextSafes.total)
  }

  async function openSafe(safe: SafeSummary) {
    const [nextMembers, nextUsers, nextRoles, nextRoleGrants] = await Promise.all([
      fetchSafeMembers(safe.id),
      fetchAssignableUsers(),
      fetchRoles(),
      fetchSafeRoleGrants(safe.id),
    ])
    setSelectedSafe(safe)
    setMembers(nextMembers)
    setAssignableUsers(nextUsers)
    setAssignUserId(nextUsers[0]?.id ?? '')
    setAssignPermissions(emptyPermissions)
    setRoles(nextRoles)
    setRoleGrants(nextRoleGrants)
    setAssignRoleId(nextRoles.find((role) => role.name.toLowerCase() === 'dev')?.id ?? nextRoles[0]?.id ?? '')
    setRolePermissions(emptyPermissions)
  }

  useEffect(() => {
    document.title = 'Safes'
  }, [])

  useEffect(() => {
    reload().catch((caught: unknown) => {
      setError(caught instanceof Error ? caught.message : 'Unable to load safes.')
    })
  }, [])

  async function handleCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!user) {
      return
    }

    const nextName = name.trim()
    if (!nextName) {
      setError('Enter a safe name.')
      return
    }

    setError(null)
    setSaving(true)
    try {
      await createSafe(user.csrfToken, { name: nextName, description: description.trim() })
      setName('')
      setDescription('')
      await reload(1)
      setTab('view')
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to create the safe.')
    } finally {
      setSaving(false)
    }
  }

  async function handleAssign(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!user || !selectedSafe || !assignUserId) {
      return
    }
    if (!assignPermissions.see && !assignPermissions.showPassword && !assignPermissions.connect) {
      setError('Select at least one permission.')
      return
    }
    if (!assignPermissions.see && (assignPermissions.showPassword || assignPermissions.connect)) {
      setError('See permission is required before show password or connect.')
      return
    }

    setError(null)
    setSaving(true)
    try {
      await saveSafeMember(user.csrfToken, selectedSafe.id, assignUserId, assignPermissions)
      await openSafe(selectedSafe)
      await reload()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to assign the user.')
    } finally {
      setSaving(false)
    }
  }

  async function handleMemberSave(member: SafeMember, permissions: SafePermissions) {
    if (!user || !selectedSafe) {
      return
    }
    setError(null)
    try {
      await saveSafeMember(user.csrfToken, selectedSafe.id, member.userId, permissions)
      await openSafe(selectedSafe)
      await reload()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to update the permission.')
    }
  }

  async function handleAssignRole(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!user || !selectedSafe || !assignRoleId) {
      return
    }
    if (!rolePermissions.see && !rolePermissions.showPassword && !rolePermissions.connect) {
      setError('Select at least one permission.')
      return
    }
    if (!rolePermissions.see && (rolePermissions.showPassword || rolePermissions.connect)) {
      setError('See permission is required before show password or connect.')
      return
    }

    setError(null)
    setSaving(true)
    try {
      await saveSafeRoleGrant(user.csrfToken, selectedSafe.id, assignRoleId, rolePermissions)
      await openSafe(selectedSafe)
      await reload()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to assign the role.')
    } finally {
      setSaving(false)
    }
  }

  async function handleRoleSave(grant: SafeRoleGrant, permissions: SafePermissions) {
    if (!user || !selectedSafe) {
      return
    }
    setError(null)
    try {
      await saveSafeRoleGrant(user.csrfToken, selectedSafe.id, grant.roleId, permissions)
      await openSafe(selectedSafe)
      await reload()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to update the role permission.')
    }
  }

  async function handleRoleRemove(grant: SafeRoleGrant) {
    if (!user || !selectedSafe) {
      return
    }
    if (!window.confirm(`Remove the ${grant.name} role from ${selectedSafe.name}?`)) {
      return
    }
    setError(null)
    try {
      await removeSafeRoleGrant(user.csrfToken, selectedSafe.id, grant.roleId)
      await openSafe(selectedSafe)
      await reload()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to remove the role.')
    }
  }

  async function handleDelete(safe: SafeSummary) {
    if (!user) {
      return
    }
    if (!window.confirm(`Delete ${safe.name}? Its targets and accounts will also be deleted. This cannot be undone.`)) {
      return
    }
    setError(null)
    try {
      await deleteSafe(user.csrfToken, safe.id)
      const nextPage = safes.length === 1 && page > 1 ? page - 1 : page
      await reload(nextPage)
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to delete the safe.')
    }
  }

  async function handleRemove(member: SafeMember) {
    if (!user || !selectedSafe) {
      return
    }
    if (!window.confirm(`Remove ${member.displayName} from ${selectedSafe.name}?`)) {
      return
    }
    setError(null)
    try {
      await removeSafeMember(user.csrfToken, selectedSafe.id, member.userId)
      await openSafe(selectedSafe)
      await reload()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to remove the user.')
    }
  }

  return (
    <section className="w-full">
      <div>
        <p className="text-base font-medium text-brand">Access</p>
        <h2 className="mt-2 text-4xl font-semibold tracking-tight">Safes</h2>
        <p className="mt-3 text-lg text-muted">
          A safe is an access boundary. The list shows whether you can see the safe, show a password, or connect.
        </p>
      </div>

      <div className={`mt-6 flex flex-wrap items-center gap-3 ${administrator ? 'justify-between' : 'justify-end'}`}>
        {administrator ? (
          <div role="tablist" aria-label="Safe management" className="flex gap-2">
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'view'}
              onClick={() => {
                setTab('view')
                setSelectedSafe(null)
              }}
              className={`rounded-md px-4 py-2 text-sm font-medium ${
                tab === 'view' ? 'bg-brand text-white' : 'border border-line bg-panel text-ink hover:bg-slate-100'
              }`}
            >
              View safes
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'create'}
              onClick={() => {
                setTab('create')
                setSelectedSafe(null)
              }}
              className={`rounded-md px-4 py-2 text-sm font-medium ${
                tab === 'create' ? 'bg-brand text-white' : 'border border-line bg-panel text-ink hover:bg-slate-100'
              }`}
            >
              Create safe
            </button>
          </div>
        ) : null}
        <RefreshButton
          refreshing={refreshing}
          onRefresh={() => {
            setRefreshing(true)
            setError(null)
            void reload()
              .then(async () => {
                if (selectedSafe) {
                  await openSafe(selectedSafe)
                }
              })
              .catch((caught: unknown) => {
                setError(caught instanceof Error ? caught.message : 'Unable to load safes.')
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

      {administrator && tab === 'create' ? (
        <form className="mt-6 rounded-xl border border-line bg-panel p-6 shadow-sm" onSubmit={handleCreate}>
          <h3 className="text-xl font-semibold">Create safe</h3>
          <div className="mt-5 grid gap-4">
            <label className="block text-sm font-medium">
              Name
              <input
                value={name}
                onChange={(event) => setName(event.target.value)}
                className="mt-2 w-full rounded-md border border-line px-3 py-2 text-base"
              />
            </label>
            <label className="block text-sm font-medium">
              Description
              <input
                value={description}
                onChange={(event) => setDescription(event.target.value)}
                className="mt-2 w-full rounded-md border border-line px-3 py-2 text-base"
              />
            </label>
          </div>
          <button
            type="submit"
            disabled={saving}
            className="mt-5 rounded-md bg-brand px-4 py-2 text-sm font-medium text-white hover:bg-brand-strong disabled:opacity-70"
          >
            {saving ? 'Creating...' : 'Create safe'}
          </button>
        </form>
      ) : selectedSafe && administrator ? (
        <div className="mt-6 rounded-xl border border-line bg-panel p-6 shadow-sm">
          <button
            type="button"
            onClick={() => setSelectedSafe(null)}
            className="text-sm font-medium text-brand hover:underline"
          >
            Back to safes
          </button>
          <h3 className="mt-3 text-xl font-semibold">{selectedSafe.name}</h3>
          <p className="mt-1 text-sm text-muted">{selectedSafe.description || 'No description.'}</p>

          <div role="tablist" aria-label="Safe assignment" className="mt-5 flex gap-2">
            <button
              type="button"
              role="tab"
              aria-selected={assignTab === 'users'}
              onClick={() => setAssignTab('users')}
              className={`rounded-md px-4 py-2 text-sm font-medium ${
                assignTab === 'users' ? 'bg-brand text-white' : 'border border-line bg-panel text-ink hover:bg-slate-100'
              }`}
            >
              Users
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={assignTab === 'roles'}
              onClick={() => setAssignTab('roles')}
              className={`rounded-md px-4 py-2 text-sm font-medium ${
                assignTab === 'roles' ? 'bg-brand text-white' : 'border border-line bg-panel text-ink hover:bg-slate-100'
              }`}
            >
              Roles
            </button>
          </div>

          {assignTab === 'users' ? (
          <>
          <form className="mt-5 grid gap-4 md:grid-cols-2" onSubmit={handleAssign}>
            <label className="block text-sm font-medium">
              User
              <select
                value={assignUserId}
                onChange={(event) => setAssignUserId(event.target.value)}
                className="mt-2 w-full rounded-md border border-line bg-white px-3 py-2 text-base"
              >
                {assignableUsers.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.displayName} ({item.username})
                  </option>
                ))}
              </select>
            </label>
            <fieldset className="text-sm font-medium">
              <legend>Permissions</legend>
              <div className="mt-2 flex flex-wrap gap-4">
                {(
                  [
                    ['see', 'See'],
                    ['showPassword', 'Show password'],
                    ['connect', 'Connect'],
                  ] as const
                ).map(([key, label]) => (
                  <label key={key} className="flex items-center gap-2 font-normal">
                    <input
                      type="checkbox"
                      checked={assignPermissions[key]}
                      onChange={(event) =>
                        setAssignPermissions((current) => ({ ...current, [key]: event.target.checked }))
                      }
                    />
                    {label}
                  </label>
                ))}
              </div>
            </fieldset>
            <button
              type="submit"
              disabled={saving || !assignUserId}
              className="rounded-md bg-brand px-4 py-2 text-sm font-medium text-white hover:bg-brand-strong disabled:opacity-70 md:col-span-2 md:w-fit"
            >
              {saving ? 'Saving...' : 'Assign user'}
            </button>
          </form>

          <div className="mt-6 overflow-x-auto">
            <table className="min-w-full text-left text-sm">
              <thead className="border-b border-line text-muted">
                <tr>
                  <th className="px-3 py-2 font-medium">User</th>
                  <th className="px-3 py-2 font-medium">See</th>
                  <th className="px-3 py-2 font-medium">Show password</th>
                  <th className="px-3 py-2 font-medium">Connect</th>
                  <th className="px-3 py-2 font-medium">Action</th>
                </tr>
              </thead>
              <tbody>
                {members.map((member) => (
                  <tr key={member.userId} className="border-b border-line last:border-b-0">
                    <td className="px-3 py-3">
                      <p className="font-medium">{member.displayName}</p>
                      <p className="text-muted">{member.username}</p>
                    </td>
                    {(['see', 'showPassword', 'connect'] as const).map((key) => (
                      <td key={key} className="px-3 py-3">
                        <input
                          type="checkbox"
                          aria-label={`${key} for ${member.displayName}`}
                          checked={member.permissions[key]}
                          onChange={(event) => {
                            void handleMemberSave(member, {
                              ...member.permissions,
                              [key]: event.target.checked,
                            })
                          }}
                        />
                      </td>
                    ))}
                    <td className="px-3 py-3">
                      <ActionMenu
                        label={`Actions for ${member.displayName}`}
                        items={[
                          {
                            label: 'Remove',
                            danger: true,
                            onSelect: () => {
                              void handleRemove(member)
                            },
                          },
                        ]}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {members.length === 0 ? <p className="mt-4 text-sm text-muted">No users are assigned to this safe.</p> : null}
          </div>
          </>
          ) : (
          <>
          <form className="mt-5 grid gap-4 md:grid-cols-2" onSubmit={handleAssignRole}>
            <label className="block text-sm font-medium">
              Role
              <select
                value={assignRoleId}
                onChange={(event) => setAssignRoleId(event.target.value)}
                className="mt-2 w-full rounded-md border border-line bg-white px-3 py-2 text-base"
              >
                {roles.map((role) => (
                  <option key={role.id} value={role.id}>
                    {role.name}
                  </option>
                ))}
              </select>
            </label>
            <fieldset className="text-sm font-medium">
              <legend>Permissions</legend>
              <div className="mt-2 flex flex-wrap gap-4">
                {(
                  [
                    ['see', 'See'],
                    ['showPassword', 'Show password'],
                    ['connect', 'Connect'],
                  ] as const
                ).map(([key, label]) => (
                  <label key={key} className="flex items-center gap-2 font-normal">
                    <input
                      type="checkbox"
                      checked={rolePermissions[key]}
                      onChange={(event) =>
                        setRolePermissions((current) => ({ ...current, [key]: event.target.checked }))
                      }
                    />
                    {label}
                  </label>
                ))}
              </div>
            </fieldset>
            <button
              type="submit"
              disabled={saving || !assignRoleId}
              className="rounded-md bg-brand px-4 py-2 text-sm font-medium text-white hover:bg-brand-strong disabled:opacity-70 md:col-span-2 md:w-fit"
            >
              {saving ? 'Saving...' : 'Assign role'}
            </button>
          </form>

          <div className="mt-6 overflow-x-auto">
            <table className="min-w-full text-left text-sm">
              <thead className="border-b border-line text-muted">
                <tr>
                  <th className="px-3 py-2 font-medium">Role</th>
                  <th className="px-3 py-2 font-medium">See</th>
                  <th className="px-3 py-2 font-medium">Show password</th>
                  <th className="px-3 py-2 font-medium">Connect</th>
                  <th className="px-3 py-2 font-medium">Action</th>
                </tr>
              </thead>
              <tbody>
                {roleGrants.map((grant) => (
                  <tr key={grant.roleId} className="border-b border-line last:border-b-0">
                    <td className="px-3 py-3 font-medium">{grant.name}</td>
                    {(['see', 'showPassword', 'connect'] as const).map((key) => (
                      <td key={key} className="px-3 py-3">
                        <input
                          type="checkbox"
                          aria-label={`${key} for ${grant.name}`}
                          checked={grant.permissions[key]}
                          onChange={(event) => {
                            void handleRoleSave(grant, {
                              ...grant.permissions,
                              [key]: event.target.checked,
                            })
                          }}
                        />
                      </td>
                    ))}
                    <td className="px-3 py-3">
                      <ActionMenu
                        label={`Actions for ${grant.name}`}
                        items={[
                          {
                            label: 'Remove',
                            danger: true,
                            onSelect: () => {
                              void handleRoleRemove(grant)
                            },
                          },
                        ]}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {roleGrants.length === 0 ? (
              <p className="mt-4 text-sm text-muted">No roles are assigned to this safe.</p>
            ) : null}
          </div>
          </>
          )}
        </div>
      ) : (
        <div className="mt-6 overflow-x-auto rounded-xl border border-line bg-panel shadow-sm">
          <table className="min-w-full text-left text-sm">
            <thead className="border-b border-line text-muted">
              <tr>
                <th className="px-4 py-3 font-medium">Safe</th>
                <th className="px-4 py-3 font-medium">See</th>
                <th className="px-4 py-3 font-medium">Show password</th>
                <th className="px-4 py-3 font-medium">Connect</th>
                {administrator ? <th className="px-4 py-3 font-medium">Access</th> : null}
                <th className="px-4 py-3 font-medium">Action</th>
              </tr>
            </thead>
            <tbody>
              {safes.map((safe) => (
                <tr key={safe.id} className="border-b border-line last:border-b-0">
                  <td className="px-4 py-4">
                    <p className="font-medium">{safe.name}</p>
                    <p className="text-muted">{safe.description || 'No description.'}</p>
                  </td>
                  <td className="px-4 py-4">{permissionLabel(safe.permissions.see)}</td>
                  <td className="px-4 py-4">{permissionLabel(safe.permissions.showPassword)}</td>
                  <td className="px-4 py-4">{permissionLabel(safe.permissions.connect)}</td>
                  {administrator ? (
                    <td className="px-4 py-4">
                      {safe.memberCount} {safe.memberCount === 1 ? 'user' : 'users'}, {safe.roleCount}{' '}
                      {safe.roleCount === 1 ? 'role' : 'roles'}
                    </td>
                  ) : null}
                  <td className="px-4 py-4">
                    <ActionMenu
                      label={`Actions for ${safe.name}`}
                      items={[
                        ...(administrator
                          ? [
                              {
                                label: 'Assign access',
                                onSelect: () => {
                                  setError(null)
                                  void openSafe(safe).catch((caught: unknown) => {
                                    setError(caught instanceof Error ? caught.message : 'Unable to load safe members.')
                                  })
                                },
                              },
                            ]
                          : []),
                        {
                          label: 'Delete',
                          danger: true,
                          onSelect: () => {
                            void handleDelete(safe)
                          },
                        },
                      ]}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {safes.length === 0 ? <p className="px-4 py-4 text-sm text-muted">No safes to show.</p> : null}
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
                    setError(caught instanceof Error ? caught.message : 'Unable to load safes.')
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
                    setError(caught instanceof Error ? caught.message : 'Unable to load safes.')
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
