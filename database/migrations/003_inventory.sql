CREATE TABLE platforms (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name VARCHAR(128) NOT NULL,
  protocol VARCHAR(8) NOT NULL,
  adapter_key VARCHAR(64) NOT NULL,
  rotation_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  password_policy JSONB NOT NULL DEFAULT '{}'::jsonb,
  rotate_after_use BOOLEAN NOT NULL DEFAULT FALSE,
  rotation_interval_seconds INTEGER,
  idle_timeout_seconds INTEGER NOT NULL,
  absolute_timeout_seconds INTEGER NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  CONSTRAINT platforms_name_key UNIQUE (name),
  CONSTRAINT platforms_protocol_check CHECK (protocol IN ('SSH', 'RDP')),
  CONSTRAINT platforms_adapter_key_check CHECK (adapter_key IN ('debian_ssh', 'debian_xrdp')),
  CONSTRAINT platforms_rotation_interval_check CHECK (
    rotation_interval_seconds IS NULL OR rotation_interval_seconds > 0
  ),
  CONSTRAINT platforms_idle_timeout_check CHECK (idle_timeout_seconds > 0),
  CONSTRAINT platforms_absolute_timeout_check CHECK (absolute_timeout_seconds >= idle_timeout_seconds)
);

CREATE TABLE target_servers (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name VARCHAR(128) NOT NULL,
  address VARCHAR(255) NOT NULL,
  port INTEGER NOT NULL,
  protocol VARCHAR(8) NOT NULL,
  platform_id UUID NOT NULL REFERENCES platforms (id),
  host_identity VARCHAR(255) NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT target_servers_name_key UNIQUE (name),
  CONSTRAINT target_servers_address_protocol_port_key UNIQUE (address, protocol, port),
  CONSTRAINT target_servers_protocol_check CHECK (protocol IN ('SSH', 'RDP')),
  CONSTRAINT target_servers_port_check CHECK (port BETWEEN 1 AND 65535),
  CONSTRAINT target_servers_host_identity_length CHECK (char_length(host_identity) BETWEEN 1 AND 255)
);

CREATE TABLE accounts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  safe_id UUID NOT NULL REFERENCES safes (id),
  target_id UUID NOT NULL REFERENCES target_servers (id),
  username VARCHAR(128) NOT NULL,
  status VARCHAR(32) NOT NULL DEFAULT 'active',
  credential_state VARCHAR(32) NOT NULL DEFAULT 'unverified',
  current_credential_id UUID,
  last_verified_at TIMESTAMPTZ,
  last_rotated_at TIMESTAMPTZ,
  next_rotation_at TIMESTAMPTZ,
  created_by UUID NOT NULL REFERENCES users (id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT accounts_username_length CHECK (char_length(username) BETWEEN 1 AND 128),
  CONSTRAINT accounts_status_check CHECK (status IN ('active', 'disabled', 'quarantined', 'archived')),
  CONSTRAINT accounts_credential_state_check CHECK (
    credential_state IN ('unverified', 'verified', 'rotation_pending', 'unknown')
  )
);

CREATE UNIQUE INDEX accounts_target_username_active_idx
  ON accounts (target_id, username)
  WHERE status <> 'archived';

CREATE INDEX platforms_protocol_idx ON platforms (protocol);
CREATE INDEX target_servers_platform_id_idx ON target_servers (platform_id);
CREATE INDEX accounts_safe_id_idx ON accounts (safe_id);
CREATE INDEX accounts_target_id_idx ON accounts (target_id);
CREATE INDEX accounts_created_by_idx ON accounts (created_by);
CREATE INDEX accounts_status_idx ON accounts (status);

CREATE OR REPLACE FUNCTION enforce_target_platform_protocol()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
  platform_protocol VARCHAR(8);
BEGIN
  SELECT protocol
    INTO platform_protocol
    FROM platforms
   WHERE id = NEW.platform_id;

  IF platform_protocol IS NULL THEN
    RAISE EXCEPTION 'platform % does not exist', NEW.platform_id;
  END IF;

  IF platform_protocol <> NEW.protocol THEN
    RAISE EXCEPTION 'target protocol % does not match platform protocol %', NEW.protocol, platform_protocol;
  END IF;

  RETURN NEW;
END;
$$;

CREATE TRIGGER target_servers_protocol_matches_platform
BEFORE INSERT OR UPDATE OF platform_id, protocol
ON target_servers
FOR EACH ROW
EXECUTE FUNCTION enforce_target_platform_protocol();
