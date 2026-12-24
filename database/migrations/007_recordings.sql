CREATE TABLE session_recordings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  session_id UUID NOT NULL REFERENCES sessions (id),
  format VARCHAR(32) NOT NULL,
  artifact_ref VARCHAR(255) NOT NULL,
  key_id VARCHAR(64) NOT NULL,
  byte_count BIGINT NOT NULL,
  integrity_digest CHAR(64) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ,
  status VARCHAR(32) NOT NULL DEFAULT 'pending',
  CONSTRAINT session_recordings_session_id_key UNIQUE (session_id),
  CONSTRAINT session_recordings_byte_count_check CHECK (byte_count >= 0),
  CONSTRAINT session_recordings_status_check CHECK (
    status IN ('pending', 'available', 'expired', 'failed')
  )
);

CREATE INDEX session_recordings_expires_at_idx ON session_recordings (expires_at);
