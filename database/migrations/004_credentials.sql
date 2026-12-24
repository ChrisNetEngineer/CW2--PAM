CREATE TABLE credentials (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id UUID NOT NULL REFERENCES accounts (id),
  version INTEGER NOT NULL,
  key_id VARCHAR(64) NOT NULL,
  ciphertext BYTEA NOT NULL,
  nonce BYTEA NOT NULL,
  auth_tag BYTEA NOT NULL,
  state VARCHAR(16) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  activated_at TIMESTAMPTZ,
  retired_at TIMESTAMPTZ,
  CONSTRAINT credentials_account_version_key UNIQUE (account_id, version),
  CONSTRAINT credentials_account_id_id_key UNIQUE (account_id, id),
  CONSTRAINT credentials_version_check CHECK (version >= 1),
  CONSTRAINT credentials_state_check CHECK (state IN ('pending', 'current', 'retired', 'rejected')),
  CONSTRAINT credentials_nonce_length_check CHECK (octet_length(nonce) = 12),
  CONSTRAINT credentials_auth_tag_length_check CHECK (octet_length(auth_tag) = 16),
  CONSTRAINT credentials_ciphertext_length_check CHECK (octet_length(ciphertext) > 0)
);

CREATE UNIQUE INDEX credentials_one_current_idx
  ON credentials (account_id)
  WHERE state = 'current';

CREATE UNIQUE INDEX credentials_one_pending_idx
  ON credentials (account_id)
  WHERE state = 'pending';

CREATE INDEX credentials_account_id_idx ON credentials (account_id);

ALTER TABLE accounts
  ADD CONSTRAINT accounts_current_credential_fk
  FOREIGN KEY (id, current_credential_id)
  REFERENCES credentials (account_id, id);
