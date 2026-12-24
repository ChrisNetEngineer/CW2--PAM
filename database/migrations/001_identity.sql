CREATE TABLE users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  username_normalized VARCHAR(64) NOT NULL,
  display_name VARCHAR(128) NOT NULL,
  password_hash TEXT NOT NULL,
  role VARCHAR(32) NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  must_change_password BOOLEAN NOT NULL DEFAULT TRUE,
  auth_version INTEGER NOT NULL DEFAULT 1,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_login_at TIMESTAMPTZ,
  CONSTRAINT users_username_normalized_key UNIQUE (username_normalized),
  CONSTRAINT users_username_normalized_format CHECK (username_normalized = lower(username_normalized)),
  CONSTRAINT users_username_normalized_length CHECK (char_length(username_normalized) BETWEEN 3 AND 64),
  CONSTRAINT users_display_name_length CHECK (char_length(display_name) BETWEEN 1 AND 128),
  CONSTRAINT users_role_check CHECK (role IN ('administrator', 'operator', 'auditor')),
  CONSTRAINT users_auth_version_check CHECK (auth_version >= 1)
);

CREATE TABLE web_auth_sessions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users (id),
  token_digest CHAR(64) NOT NULL,
  csrf_digest CHAR(64) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  absolute_expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  auth_version INTEGER NOT NULL,
  CONSTRAINT web_auth_sessions_token_digest_key UNIQUE (token_digest),
  CONSTRAINT web_auth_sessions_auth_version_check CHECK (auth_version >= 1),
  CONSTRAINT web_auth_sessions_expiry_check CHECK (expires_at <= absolute_expires_at)
);

CREATE INDEX web_auth_sessions_user_id_idx ON web_auth_sessions (user_id);
CREATE INDEX web_auth_sessions_expires_at_idx ON web_auth_sessions (expires_at);
