export type SessionUser = {
  id: string
  username: string
  displayName: string
  role: string
  mustChangePassword: boolean
  expiresAt: string
  csrfToken: string
}

export type DashboardChartSlice = {
  key: string
  label: string
  value: number
}

export type DashboardSummary = {
  counts: {
    users: number
    safes: number
    accounts: number
    activeSessions: number
  }
  charts: {
    accountCredentials: DashboardChartSlice[]
    sessionStatuses: DashboardChartSlice[]
    sessionsByDay: DashboardChartSlice[]
    usersByRole: DashboardChartSlice[]
  }
}

function apiBaseUrl(): string {
  return import.meta.env.VITE_API_BASE_URL?.replace(/\/$/, '') ?? ''
}

async function apiFetch(path: string, init: RequestInit = {}): Promise<Response> {
  return fetch(`${apiBaseUrl()}${path}`, {
    ...init,
    credentials: 'include',
    headers: {
      Accept: 'application/json',
      ...init.headers,
    },
  })
}

export async function fetchCurrentUser(): Promise<SessionUser | null> {
  const response = await apiFetch('/api/v1/auth/me')
  if (response.status === 401) {
    return null
  }
  if (!response.ok) {
    throw new Error('Unable to load the current session.')
  }
  const body = (await response.json()) as { data: SessionUser }
  return body.data
}

export type ManagedUser = {
  id: string
  username: string
  displayName: string
  role: string
  enabled: boolean
  mustChangePassword: boolean
  lastLoginAt: string | null
}

export type RoleOption = {
  id: string
  name: string
  builtIn: boolean
}

async function readError(response: Response, fallback: string): Promise<string> {
  try {
    const body = (await response.json()) as { error?: { message?: string } }
    return body.error?.message ?? fallback
  } catch {
    return fallback
  }
}

export type UserPage = {
  items: ManagedUser[]
  page: number
  pageSize: number
  total: number
}

export async function fetchUsers(page = 1): Promise<UserPage> {
  const response = await apiFetch(`/api/v1/users?page=${page}`)
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to load users.'))
  }
  const body = (await response.json()) as { data: UserPage }
  return body.data
}

export async function fetchRoles(): Promise<RoleOption[]> {
  const response = await apiFetch('/api/v1/roles')
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to load roles.'))
  }
  const body = (await response.json()) as { data: RoleOption[] }
  return body.data
}

export async function createRole(csrfToken: string, name: string): Promise<RoleOption> {
  const response = await apiFetch('/api/v1/roles', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfToken,
    },
    body: JSON.stringify({ name }),
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to add the role.'))
  }
  const body = (await response.json()) as { data: RoleOption }
  return body.data
}

export async function createUser(
  csrfToken: string,
  input: { username: string; displayName: string; role: string; initialPassword: string },
): Promise<ManagedUser> {
  const response = await apiFetch('/api/v1/users', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfToken,
    },
    body: JSON.stringify(input),
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to create the user.'))
  }
  const body = (await response.json()) as { data: ManagedUser }
  return body.data
}

export async function updateUser(
  csrfToken: string,
  userId: string,
  input: { enabled?: boolean; role?: string },
): Promise<ManagedUser> {
  const response = await apiFetch(`/api/v1/users/${userId}`, {
    method: 'PATCH',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfToken,
    },
    body: JSON.stringify(input),
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to update the user.'))
  }
  const body = (await response.json()) as { data: ManagedUser }
  return body.data
}

export async function resetUserMfa(csrfToken: string, userId: string): Promise<void> {
  const response = await apiFetch(`/api/v1/users/${userId}/mfa/reset`, {
    method: 'POST',
    headers: {
      'X-CSRF-Token': csrfToken,
    },
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to reset the authenticator.'))
  }
}

export async function deleteUser(csrfToken: string, userId: string): Promise<void> {
  const response = await apiFetch(`/api/v1/users/${userId}`, {
    method: 'DELETE',
    headers: {
      'X-CSRF-Token': csrfToken,
    },
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to delete the user.'))
  }
}

export type SafePermissions = {
  see: boolean
  showPassword: boolean
  connect: boolean
}

export type SafeSummary = {
  id: string
  name: string
  description: string
  status: string
  memberCount: number
  roleCount: number
  permissions: SafePermissions
}

export type SafePage = {
  items: SafeSummary[]
  page: number
  pageSize: number
  total: number
}

export type SafeMember = {
  userId: string
  username: string
  displayName: string
  enabled: boolean
  permissions: SafePermissions
}

export type AssignableUser = {
  id: string
  username: string
  displayName: string
}

export type SafeRoleGrant = {
  roleId: string
  name: string
  permissions: SafePermissions
}

export async function fetchSafes(page = 1): Promise<SafePage> {
  const response = await apiFetch(`/api/v1/safes?page=${page}`)
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to load safes.'))
  }
  const body = (await response.json()) as { data: SafePage }
  return body.data
}

export async function deleteSafe(csrfToken: string, safeId: string): Promise<void> {
  const response = await apiFetch(`/api/v1/safes/${safeId}`, {
    method: 'DELETE',
    headers: {
      'X-CSRF-Token': csrfToken,
    },
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to delete the safe.'))
  }
}

export async function createSafe(
  csrfToken: string,
  input: { name: string; description: string },
): Promise<SafeSummary> {
  const response = await apiFetch('/api/v1/safes', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfToken,
    },
    body: JSON.stringify(input),
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to create the safe.'))
  }
  const body = (await response.json()) as { data: SafeSummary }
  return body.data
}

export async function fetchSafeMembers(safeId: string): Promise<SafeMember[]> {
  const response = await apiFetch(`/api/v1/safes/${safeId}/members`)
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to load safe members.'))
  }
  const body = (await response.json()) as { data: SafeMember[] }
  return body.data
}

export async function fetchAssignableUsers(): Promise<AssignableUser[]> {
  const response = await apiFetch('/api/v1/safes/assignable-users')
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to load users.'))
  }
  const body = (await response.json()) as { data: AssignableUser[] }
  return body.data
}

export async function saveSafeMember(
  csrfToken: string,
  safeId: string,
  userId: string,
  permissions: SafePermissions,
): Promise<SafeMember> {
  const response = await apiFetch(`/api/v1/safes/${safeId}/members/${userId}`, {
    method: 'PUT',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfToken,
    },
    body: JSON.stringify(permissions),
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to assign the user.'))
  }
  const body = (await response.json()) as { data: SafeMember }
  return body.data
}

export async function removeSafeMember(csrfToken: string, safeId: string, userId: string): Promise<void> {
  const response = await apiFetch(`/api/v1/safes/${safeId}/members/${userId}`, {
    method: 'DELETE',
    headers: {
      'X-CSRF-Token': csrfToken,
    },
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to remove the user.'))
  }
}

export async function fetchSafeRoleGrants(safeId: string): Promise<SafeRoleGrant[]> {
  const response = await apiFetch(`/api/v1/safes/${safeId}/role-grants`)
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to load role permissions.'))
  }
  const body = (await response.json()) as { data: SafeRoleGrant[] }
  return body.data
}

export async function saveSafeRoleGrant(
  csrfToken: string,
  safeId: string,
  roleId: string,
  permissions: SafePermissions,
): Promise<SafeRoleGrant> {
  const response = await apiFetch(`/api/v1/safes/${safeId}/role-grants/${roleId}`, {
    method: 'PUT',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfToken,
    },
    body: JSON.stringify(permissions),
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to assign the role.'))
  }
  const body = (await response.json()) as { data: SafeRoleGrant }
  return body.data
}

export async function removeSafeRoleGrant(csrfToken: string, safeId: string, roleId: string): Promise<void> {
  const response = await apiFetch(`/api/v1/safes/${safeId}/role-grants/${roleId}`, {
    method: 'DELETE',
    headers: {
      'X-CSRF-Token': csrfToken,
    },
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to remove the role.'))
  }
}

export type PlatformOption = {
  id: string
  name: string
  protocol: 'SSH' | 'RDP'
  adapterKey: string
  enabled: boolean
}

export type ManagedTarget = {
  id: string
  name: string
  address: string
  port: number
  protocol: 'SSH' | 'RDP'
  platformId: string
  platformName: string
  safeId: string
  safeName: string
  hostIdentity: string | null
  enabled: boolean
}

export type AssignableSafe = {
  id: string
  name: string
}

export type TargetPage = {
  items: ManagedTarget[]
  page: number
  pageSize: number
  total: number
}

export async function fetchPlatforms(): Promise<PlatformOption[]> {
  const response = await apiFetch('/api/v1/platforms')
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to load platforms.'))
  }
  const body = (await response.json()) as { data: PlatformOption[] }
  return body.data
}

export type TargetAllowlist = {
  addresses: string[]
  ports: number[]
}

export async function fetchTargetAllowlist(): Promise<TargetAllowlist> {
  const response = await apiFetch('/api/v1/targets/allowlist')
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to load the target allowlist.'))
  }
  const body = (await response.json()) as { data: TargetAllowlist }
  return body.data
}

export async function fetchAssignableSafes(): Promise<AssignableSafe[]> {
  const response = await apiFetch('/api/v1/targets/assignable-safes')
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to load safes.'))
  }
  const body = (await response.json()) as { data: AssignableSafe[] }
  return body.data
}

export async function fetchTargets(page = 1): Promise<TargetPage> {
  const response = await apiFetch(`/api/v1/targets?page=${page}`)
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to load targets.'))
  }
  const body = (await response.json()) as { data: TargetPage }
  return body.data
}

export async function createTarget(
  csrfToken: string,
  input: {
    name: string
    address: string
    port: number
    protocol: 'SSH' | 'RDP'
    platformId: string
    safeId: string
  },
): Promise<ManagedTarget> {
  const response = await apiFetch('/api/v1/targets', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfToken,
    },
    body: JSON.stringify(input),
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to register the target.'))
  }
  const body = (await response.json()) as { data: ManagedTarget }
  return body.data
}

export async function deleteTarget(csrfToken: string, targetId: string): Promise<void> {
  const response = await apiFetch(`/api/v1/targets/${targetId}`, {
    method: 'DELETE',
    headers: {
      'X-CSRF-Token': csrfToken,
    },
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to delete the target.'))
  }
}

export async function updateTarget(csrfToken: string, targetId: string, enabled: boolean): Promise<ManagedTarget> {
  const response = await apiFetch(`/api/v1/targets/${targetId}`, {
    method: 'PATCH',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfToken,
    },
    body: JSON.stringify({ enabled }),
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to update the target.'))
  }
  const body = (await response.json()) as { data: ManagedTarget }
  return body.data
}

export type ManagedAccount = {
  id: string
  username: string
  status: 'active' | 'disabled' | 'archived' | 'quarantined'
  credentialState: 'unverified' | 'verified' | 'rotation_pending' | 'unknown'
  safeId: string
  safeName: string
  targetId: string
  targetName: string
  platformName: string
  protocol: 'SSH' | 'RDP'
  purpose: 'managed' | 'reconcile'
  lastVerifiedAt: string | null
  lastRotatedAt: string | null
  accessStart: string | null
  accessEnd: string | null
  accessOpen: boolean
  canConnect?: boolean
  canShowPassword?: boolean
  canReconcile?: boolean
}

export type AccountPage = {
  items: ManagedAccount[]
  page: number
  pageSize: number
  total: number
}

export type AssignableTarget = {
  id: string
  name: string
  address: string
  port: number
  protocol: 'SSH' | 'RDP'
  platformName: string
}

export async function fetchAccounts(page = 1, archived = false): Promise<AccountPage> {
  const query = archived ? `page=${page}&archived=1` : `page=${page}`
  const response = await apiFetch(`/api/v1/accounts?${query}`)
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to load accounts.'))
  }
  const body = (await response.json()) as { data: AccountPage }
  return body.data
}

export async function fetchAccountSafes(): Promise<AssignableSafe[]> {
  const response = await apiFetch('/api/v1/accounts/assignable-safes')
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to load safes.'))
  }
  const body = (await response.json()) as { data: AssignableSafe[] }
  return body.data
}

export async function fetchAccountTargets(safeId: string): Promise<AssignableTarget[]> {
  const response = await apiFetch(`/api/v1/accounts/assignable-targets?safeId=${encodeURIComponent(safeId)}`)
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to load targets.'))
  }
  const body = (await response.json()) as { data: AssignableTarget[] }
  return body.data
}

export async function createAccount(
  csrfToken: string,
  input: { safeId: string; targetId: string; username: string; password: string; purpose?: 'managed' | 'reconcile' },
): Promise<ManagedAccount> {
  const response = await apiFetch('/api/v1/accounts', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfToken,
    },
    body: JSON.stringify(input),
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to enrol the account.'))
  }
  const body = (await response.json()) as { data: ManagedAccount }
  return body.data
}

export type VerifyAccountResponse = {
  account: ManagedAccount
  result: 'VERIFIED' | 'AUTH_REJECTED' | 'UNREACHABLE' | 'HOST_IDENTITY_ERROR' | 'TIMEOUT' | 'UNKNOWN'
  message: string
}

export async function verifyAccount(csrfToken: string, accountId: string): Promise<VerifyAccountResponse> {
  const response = await apiFetch(`/api/v1/accounts/${accountId}/verify`, {
    method: 'POST',
    headers: {
      'X-CSRF-Token': csrfToken,
    },
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to verify the account.'))
  }
  const body = (await response.json()) as { data: VerifyAccountResponse }
  return body.data
}

export async function revealAccount(csrfToken: string, accountId: string): Promise<string> {
  const response = await apiFetch(`/api/v1/accounts/${accountId}/reveal`, {
    method: 'POST',
    headers: {
      'X-CSRF-Token': csrfToken,
    },
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to show the password.'))
  }
  const body = (await response.json()) as { data: { password: string } }
  return body.data.password
}

export async function reconcileAccount(
  csrfToken: string,
  accountId: string,
): Promise<{ account: ManagedAccount; message: string }> {
  const response = await apiFetch(`/api/v1/accounts/${accountId}/reconcile`, {
    method: 'POST',
    headers: {
      'X-CSRF-Token': csrfToken,
    },
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to reconcile the account.'))
  }
  const body = (await response.json()) as { data: { account: ManagedAccount; message: string } }
  return body.data
}

export async function rotateAccount(
  csrfToken: string,
  accountId: string,
): Promise<{ account: ManagedAccount; message: string }> {
  const response = await apiFetch(`/api/v1/accounts/${accountId}/rotate`, {
    method: 'POST',
    headers: {
      'X-CSRF-Token': csrfToken,
    },
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to change the account password.'))
  }
  const body = (await response.json()) as { data: { account: ManagedAccount; message: string } }
  return body.data
}

export async function deleteAccount(csrfToken: string, accountId: string): Promise<void> {
  const response = await apiFetch(`/api/v1/accounts/${accountId}`, {
    method: 'DELETE',
    headers: {
      'X-CSRF-Token': csrfToken,
    },
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to delete the account.'))
  }
}

export async function updateAccountAccess(
  csrfToken: string,
  accountId: string,
  start: string | null,
  end: string | null,
): Promise<{ account: ManagedAccount; message: string }> {
  const response = await apiFetch(`/api/v1/accounts/${accountId}/access`, {
    method: 'PATCH',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfToken,
    },
    body: JSON.stringify({
      start: start ? start.slice(0, 5) : null,
      end: end ? end.slice(0, 5) : null,
    }),
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to update the access hours.'))
  }
  const body = (await response.json()) as { data: { account: ManagedAccount; message: string } }
  return body.data
}

export async function updateAccount(
  csrfToken: string,
  accountId: string,
  status: 'active' | 'disabled' | 'archived',
): Promise<ManagedAccount> {
  const response = await apiFetch(`/api/v1/accounts/${accountId}`, {
    method: 'PATCH',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfToken,
    },
    body: JSON.stringify({ status }),
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to update the account.'))
  }
  const body = (await response.json()) as { data: ManagedAccount }
  return body.data
}

export type RequestedSession = {
  sessionId: string
  ticket: string
  username: string
  targetName: string
  safeName: string
}

export type PrivilegedSession = {
  id: string
  status: string
  username: string
  targetName: string
  protocol: string
}

export function sessionSocketUrl(): string {
  return `${apiBaseUrl().replace(/^http/, 'ws')}/api/v1/ws/sessions`
}

export async function requestSession(csrfToken: string, accountId: string): Promise<RequestedSession> {
  const response = await apiFetch('/api/v1/sessions', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfToken,
    },
    body: JSON.stringify({ accountId }),
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to start the session.'))
  }
  const body = (await response.json()) as { data: RequestedSession }
  return body.data
}

export async function fetchPrivilegedSession(sessionId: string): Promise<PrivilegedSession> {
  const response = await apiFetch(`/api/v1/sessions/${sessionId}`)
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to load the session.'))
  }
  const body = (await response.json()) as { data: PrivilegedSession }
  return body.data
}

export type ManagedSession = {
  id: string
  status: string
  protocol: string
  createdAt: string
  connectedAt: string | null
  endedAt: string | null
  endReason: string | null
  userUsername: string
  userDisplayName: string
  accountUsername: string
  targetName: string
  safeName: string
  live: boolean
}

export type SessionListPage = {
  items: ManagedSession[]
  page: number
  pageSize: number
  total: number
}

export async function fetchSessions(input: {
  page?: number
  status?: string
  user?: string
}): Promise<SessionListPage> {
  const params = new URLSearchParams()
  if (input.page) {
    params.set('page', String(input.page))
  }
  if (input.status) {
    params.set('status', input.status)
  }
  if (input.user) {
    params.set('user', input.user)
  }
  const query = params.toString()
  const response = await apiFetch(`/api/v1/sessions${query ? `?${query}` : ''}`)
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to load sessions.'))
  }
  const body = (await response.json()) as { data: SessionListPage }
  return body.data
}

export type SessionInputEvent = {
  occurredAt: string
  text: string
  submitted: boolean
}

export async function fetchSessionInput(sessionId: string, recordView = false): Promise<SessionInputEvent[]> {
  const query = recordView ? '?view=1' : ''
  const response = await apiFetch(`/api/v1/sessions/${sessionId}/input${query}`)
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to load the session input.'))
  }
  const body = (await response.json()) as { data: { items: SessionInputEvent[] } }
  return body.data.items
}

export async function terminateSession(csrfToken: string, sessionId: string): Promise<void> {
  const response = await apiFetch(`/api/v1/sessions/${sessionId}/terminate`, {
    method: 'POST',
    headers: {
      'X-CSRF-Token': csrfToken,
    },
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to terminate the session.'))
  }
}

export type AuditEvent = {
  id: string
  occurredAt: string
  action: string
  outcome: 'success' | 'failure' | 'denied'
  reasonCode: string | null
  sourceIp: string | null
  actorType: 'user' | 'system'
  actorUsername: string | null
  actorDisplayName: string | null
  safeName: string | null
  accountUsername: string | null
  metadata: Record<string, string>
}

export type AuditPage = {
  items: AuditEvent[]
  actions: string[]
  page: number
  pageSize: number
  total: number
}

export async function fetchAuditEvents(input: {
  page?: number
  action?: string
  outcome?: string
  actor?: string
}): Promise<AuditPage> {
  const params = new URLSearchParams()
  if (input.page) {
    params.set('page', String(input.page))
  }
  if (input.action) {
    params.set('action', input.action)
  }
  if (input.outcome) {
    params.set('outcome', input.outcome)
  }
  if (input.actor) {
    params.set('actor', input.actor)
  }
  const query = params.toString()
  const response = await apiFetch(`/api/v1/audit${query ? `?${query}` : ''}`)
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to load the audit log.'))
  }
  const body = (await response.json()) as { data: AuditPage }
  return body.data
}

export type PasswordPolicy = {
  rotationIntervalDays: number
  minLength: number
  requireUpper: boolean
  requireLower: boolean
  requireDigit: boolean
  requireSymbol: boolean
  symbols: string
  excludeAmbiguous: boolean
}

export async function fetchPasswordPolicy(): Promise<PasswordPolicy> {
  const response = await apiFetch('/api/v1/password-policy')
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to load the password policy.'))
  }
  const body = (await response.json()) as { data: PasswordPolicy }
  return body.data
}

export async function savePasswordPolicy(
  csrfToken: string,
  policy: PasswordPolicy,
): Promise<{ policy: PasswordPolicy; message: string }> {
  const response = await apiFetch('/api/v1/password-policy', {
    method: 'PUT',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfToken,
    },
    body: JSON.stringify(policy),
  })
  if (!response.ok) {
    throw new Error(await readError(response, 'Unable to save the password policy.'))
  }
  const body = (await response.json()) as { data: { policy: PasswordPolicy; message: string } }
  return body.data
}

export async function fetchDashboardSummary(): Promise<DashboardSummary> {
  const timeZone = Intl.DateTimeFormat().resolvedOptions().timeZone
  const query = timeZone ? `?timeZone=${encodeURIComponent(timeZone)}` : ''
  const response = await apiFetch(`/api/v1/dashboard/summary${query}`)
  if (response.status === 401) {
    throw new Error('UNAUTHENTICATED')
  }
  if (!response.ok) {
    throw new Error('Unable to load the dashboard.')
  }
  const body = (await response.json()) as { data: DashboardSummary }
  return body.data
}
