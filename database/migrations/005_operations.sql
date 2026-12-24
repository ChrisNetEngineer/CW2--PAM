CREATE TABLE account_leases (
  account_id UUID PRIMARY KEY REFERENCES accounts (id),
  lease_id UUID NOT NULL,
  purpose VARCHAR(16) NOT NULL,
  owner_id UUID NOT NULL REFERENCES users (id),
  acquired_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  CONSTRAINT account_leases_lease_id_key UNIQUE (lease_id),
  CONSTRAINT account_leases_purpose_check CHECK (purpose IN ('session', 'verify', 'rotate', 'recover')),
  CONSTRAINT account_leases_expiry_check CHECK (expires_at > acquired_at)
);

CREATE TABLE rotation_jobs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id UUID NOT NULL REFERENCES accounts (id),
  requested_by UUID REFERENCES users (id),
  trigger VARCHAR(32) NOT NULL,
  status VARCHAR(32) NOT NULL DEFAULT 'queued',
  attempt_count INTEGER NOT NULL DEFAULT 0,
  pending_credential_id UUID REFERENCES credentials (id),
  correlation_id UUID NOT NULL DEFAULT gen_random_uuid(),
  error_code VARCHAR(64),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  started_at TIMESTAMPTZ,
  finished_at TIMESTAMPTZ,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  idempotency_key VARCHAR(128),
  CONSTRAINT rotation_jobs_trigger_check CHECK (
    trigger IN ('manual', 'post_session', 'scheduled', 'recovery')
  ),
  CONSTRAINT rotation_jobs_status_check CHECK (
    status IN ('queued', 'running', 'verifying', 'succeeded', 'failed', 'needs_recovery')
  ),
  CONSTRAINT rotation_jobs_attempt_count_check CHECK (attempt_count >= 0)
);

CREATE UNIQUE INDEX rotation_jobs_account_idempotency_idx
  ON rotation_jobs (account_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

CREATE INDEX rotation_jobs_status_created_at_idx ON rotation_jobs (status, created_at);
CREATE INDEX rotation_jobs_account_id_idx ON rotation_jobs (account_id);
CREATE INDEX account_leases_owner_id_idx ON account_leases (owner_id);

CREATE TABLE sessions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id UUID NOT NULL REFERENCES accounts (id),
  user_id UUID NOT NULL REFERENCES users (id),
  protocol VARCHAR(8) NOT NULL,
  status VARCHAR(32) NOT NULL DEFAULT 'requested',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  connected_at TIMESTAMPTZ,
  ended_at TIMESTAMPTZ,
  last_activity_at TIMESTAMPTZ,
  end_reason VARCHAR(64),
  rotate_after_use BOOLEAN NOT NULL,
  correlation_id UUID NOT NULL DEFAULT gen_random_uuid(),
  lease_id UUID,
  CONSTRAINT sessions_protocol_check CHECK (protocol IN ('SSH', 'RDP')),
  CONSTRAINT sessions_status_check CHECK (
    status IN ('requested', 'connecting', 'active', 'closing', 'closed', 'failed', 'interrupted')
  )
);

CREATE TABLE session_tickets (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  session_id UUID NOT NULL REFERENCES sessions (id),
  user_id UUID NOT NULL REFERENCES users (id),
  purpose VARCHAR(16) NOT NULL,
  digest CHAR(64) NOT NULL,
  auth_session_id UUID NOT NULL REFERENCES web_auth_sessions (id),
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT session_tickets_digest_key UNIQUE (digest),
  CONSTRAINT session_tickets_purpose_check CHECK (purpose IN ('connect', 'observe'))
);

CREATE INDEX sessions_account_id_idx ON sessions (account_id);
CREATE INDEX sessions_user_id_idx ON sessions (user_id);
CREATE INDEX sessions_status_idx ON sessions (status);
CREATE INDEX session_tickets_session_id_idx ON session_tickets (session_id);
CREATE INDEX session_tickets_user_id_idx ON session_tickets (user_id);
CREATE INDEX session_tickets_auth_session_id_idx ON session_tickets (auth_session_id);
