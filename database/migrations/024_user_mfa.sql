CREATE TABLE user_mfa (
  user_id UUID PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
  key_id VARCHAR(64) NOT NULL,
  ciphertext BYTEA NOT NULL,
  nonce BYTEA NOT NULL,
  auth_tag BYTEA NOT NULL,
  enrolled_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_accepted_step BIGINT,
  CONSTRAINT user_mfa_nonce_length_check CHECK (octet_length(nonce) = 12),
  CONSTRAINT user_mfa_auth_tag_length_check CHECK (octet_length(auth_tag) = 16),
  CONSTRAINT user_mfa_ciphertext_length_check CHECK (octet_length(ciphertext) > 0)
);

CREATE TABLE mfa_challenges (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  token_digest CHAR(64) NOT NULL,
  purpose VARCHAR(16) NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  key_id VARCHAR(64),
  ciphertext BYTEA,
  nonce BYTEA,
  auth_tag BYTEA,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT mfa_challenges_token_digest_key UNIQUE (token_digest),
  CONSTRAINT mfa_challenges_purpose_check CHECK (purpose IN ('enroll', 'verify')),
  CONSTRAINT mfa_challenges_pending_secret_check CHECK (
    (
      purpose = 'verify'
      AND key_id IS NULL
      AND ciphertext IS NULL
      AND nonce IS NULL
      AND auth_tag IS NULL
    )
    OR (
      purpose = 'enroll'
      AND key_id IS NOT NULL
      AND ciphertext IS NOT NULL
      AND nonce IS NOT NULL
      AND auth_tag IS NOT NULL
      AND octet_length(nonce) = 12
      AND octet_length(auth_tag) = 16
      AND octet_length(ciphertext) > 0
    )
  )
);

CREATE TABLE user_recovery_codes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  code_digest CHAR(64) NOT NULL,
  used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT user_recovery_codes_digest_key UNIQUE (user_id, code_digest)
);

CREATE INDEX mfa_challenges_user_id_idx ON mfa_challenges (user_id);
CREATE INDEX mfa_challenges_expires_at_idx ON mfa_challenges (expires_at);
CREATE INDEX user_recovery_codes_user_id_idx ON user_recovery_codes (user_id);
