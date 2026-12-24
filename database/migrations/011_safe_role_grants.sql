CREATE TABLE safe_role_grants (
  safe_id UUID NOT NULL REFERENCES safes (id),
  role_id UUID NOT NULL REFERENCES roles (id),
  can_read BOOLEAN NOT NULL DEFAULT FALSE,
  can_show_password BOOLEAN NOT NULL DEFAULT FALSE,
  can_connect BOOLEAN NOT NULL DEFAULT FALSE,
  granted_by UUID NOT NULL REFERENCES users (id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (safe_id, role_id)
);

CREATE INDEX safe_role_grants_role_id_idx ON safe_role_grants (role_id);
CREATE INDEX safe_role_grants_granted_by_idx ON safe_role_grants (granted_by);
