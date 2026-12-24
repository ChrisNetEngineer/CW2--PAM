import { useMemo, useState } from 'react'
import type { RoleOption } from '@/lib/api'

type RolePickerProps = {
  id: string
  roles: RoleOption[]
  value: string
  disabled?: boolean
  onChange: (role: string) => void
  onAddRole: (role: string) => Promise<string>
}

export function RolePicker({ id, roles, value, disabled, onChange, onAddRole }: RolePickerProps) {
  const [query, setQuery] = useState(value)
  const [adding, setAdding] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const matches = useMemo(() => {
    const needle = query.trim().toLowerCase()
    if (!needle || needle === value.trim().toLowerCase()) {
      return roles
    }
    return roles.filter((role) => role.name.toLowerCase().includes(needle))
  }, [query, roles, value])

  const exactMatch = roles.find((role) => role.name.toLowerCase() === query.trim().toLowerCase())
  const canAdd = query.trim().length >= 2 && !exactMatch

  async function handleAddRole() {
    setError(null)
    setAdding(true)
    try {
      const createdName = await onAddRole(query.trim())
      setQuery(createdName)
      onChange(createdName)
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to add the role.')
    } finally {
      setAdding(false)
    }
  }

  return (
    <div>
      <input
        id={id}
        type="text"
        value={query}
        disabled={disabled}
        autoComplete="off"
        spellCheck={false}
        onChange={(event) => {
          const nextQuery = event.target.value
          setQuery(nextQuery)
          setError(null)
          const match = roles.find((role) => role.name.toLowerCase() === nextQuery.trim().toLowerCase())
          if (match) {
            onChange(match.name)
          }
        }}
        className="w-full rounded-md border border-line bg-white px-3 py-2 text-base text-ink outline-none focus-visible:border-brand focus-visible:ring-2 focus-visible:ring-brand/20"
      />
      <ul className="mt-2 max-h-36 overflow-auto rounded-md border border-line bg-panel">
        {matches.map((role) => (
          <li key={role.id}>
            <button
              type="button"
              disabled={disabled}
              onClick={() => {
                setQuery(role.name)
                onChange(role.name)
              }}
              className={`block w-full px-3 py-2 text-left text-sm ${
                role.name === value ? 'bg-brand text-white' : 'text-ink hover:bg-slate-100'
              }`}
            >
              {role.name}
            </button>
          </li>
        ))}
        {matches.length === 0 ? <li className="px-3 py-2 text-sm text-muted">No matching role.</li> : null}
      </ul>
      {canAdd ? (
        <button
          type="button"
          disabled={disabled || adding}
          onClick={() => {
            void handleAddRole()
          }}
          className="mt-2 rounded-md border border-line px-3 py-2 text-sm font-medium text-ink hover:bg-slate-100 disabled:opacity-70"
        >
          {adding ? 'Adding role...' : 'Add Role'}
        </button>
      ) : null}
      {error ? (
        <p role="alert" className="mt-2 text-sm text-ink">
          {error}
        </p>
      ) : null}
    </div>
  )
}
