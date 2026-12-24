CREATE TABLE audit_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  actor_id UUID REFERENCES users (id),
  actor_type VARCHAR(32) NOT NULL,
  action VARCHAR(64) NOT NULL,
  outcome VARCHAR(16) NOT NULL,
  safe_id UUID REFERENCES safes (id),
  account_id UUID REFERENCES accounts (id),
  session_id UUID REFERENCES sessions (id),
  job_id UUID REFERENCES rotation_jobs (id),
  request_id UUID,
  source_ip INET,
  reason_code VARCHAR(64),
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  CONSTRAINT audit_events_actor_type_check CHECK (actor_type IN ('user', 'system')),
  CONSTRAINT audit_events_outcome_check CHECK (outcome IN ('success', 'failure', 'denied'))
);

CREATE INDEX audit_events_occurred_at_idx ON audit_events (occurred_at);
CREATE INDEX audit_events_safe_id_occurred_at_idx ON audit_events (safe_id, occurred_at);
CREATE INDEX audit_events_actor_id_idx ON audit_events (actor_id);
CREATE INDEX audit_events_account_id_idx ON audit_events (account_id);
CREATE INDEX audit_events_session_id_idx ON audit_events (session_id);
CREATE INDEX audit_events_job_id_idx ON audit_events (job_id);
