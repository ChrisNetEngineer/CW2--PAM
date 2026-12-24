CREATE TABLE safes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name VARCHAR(128) NOT NULL,
  description VARCHAR(512) NOT NULL DEFAULT '',
  status VARCHAR(32) NOT NULL DEFAULT 'active',
  created_by UUID NOT NULL REFERENCES users (id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT safes_name_key UNIQUE (name),
  CONSTRAINT safes_name_length CHECK (char_length(name) BETWEEN 1 AND 128),
  CONSTRAINT safes_status_check CHECK (status IN ('active', 'archived'))
);

CREATE TABLE safe_members (
  safe_id UUID NOT NULL REFERENCES safes (id),
  user_id UUID NOT NULL REFERENCES users (id),
  can_read BOOLEAN NOT NULL DEFAULT FALSE,
  can_manage BOOLEAN NOT NULL DEFAULT FALSE,
  can_connect BOOLEAN NOT NULL DEFAULT FALSE,
  can_rotate BOOLEAN NOT NULL DEFAULT FALSE,
  can_observe BOOLEAN NOT NULL DEFAULT FALSE,
  can_terminate BOOLEAN NOT NULL DEFAULT FALSE,
  can_audit BOOLEAN NOT NULL DEFAULT FALSE,
  granted_by UUID NOT NULL REFERENCES users (id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (safe_id, user_id)
);

CREATE INDEX safes_created_by_idx ON safes (created_by);
CREATE INDEX safe_members_user_id_idx ON safe_members (user_id);
CREATE INDEX safe_members_granted_by_idx ON safe_members (granted_by);
