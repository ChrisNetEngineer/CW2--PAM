INSERT INTO platforms (
  name, protocol, adapter_key, rotation_enabled, password_policy,
  rotate_after_use, idle_timeout_seconds, absolute_timeout_seconds, enabled
)
VALUES
  ('Debian SSH', 'SSH', 'debian_ssh', FALSE, '{}'::jsonb, FALSE, 600, 3600, TRUE),
  ('Debian XRDP', 'RDP', 'debian_xrdp', FALSE, '{}'::jsonb, FALSE, 600, 3600, TRUE)
ON CONFLICT (name) DO NOTHING;
