CREATE TABLE roles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name VARCHAR(32) NOT NULL,
  name_normalized VARCHAR(32) NOT NULL,
  built_in BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT roles_name_normalized_key UNIQUE (name_normalized),
  CONSTRAINT roles_name_length CHECK (char_length(name) BETWEEN 2 AND 32),
  CONSTRAINT roles_name_normalized_length CHECK (char_length(name_normalized) BETWEEN 2 AND 32),
  CONSTRAINT roles_name_normalized_format CHECK (name_normalized = lower(name_normalized))
);

INSERT INTO roles (name, name_normalized, built_in)
VALUES
  ('administrator', 'administrator', TRUE),
  ('HR', 'hr', TRUE),
  ('IT', 'it', TRUE),
  ('DEV', 'dev', TRUE);

INSERT INTO roles (name, name_normalized, built_in)
SELECT DISTINCT users.role, lower(users.role), FALSE
  FROM users
 WHERE lower(users.role) NOT IN (SELECT name_normalized FROM roles);

ALTER TABLE users
  ADD COLUMN role_id UUID;

UPDATE users
   SET role_id = roles.id
  FROM roles
 WHERE roles.name_normalized = lower(users.role);

ALTER TABLE users
  ALTER COLUMN role_id SET NOT NULL;

ALTER TABLE users
  DROP CONSTRAINT users_role_check;

ALTER TABLE users
  DROP COLUMN role;

ALTER TABLE users
  ADD CONSTRAINT users_role_id_fkey FOREIGN KEY (role_id) REFERENCES roles (id);

CREATE INDEX users_role_id_idx ON users (role_id);
