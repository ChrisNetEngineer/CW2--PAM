UPDATE platforms
   SET rotation_interval_seconds = 2592000
 WHERE adapter_key IN ('debian_ssh', 'debian_xrdp')
   AND rotation_interval_seconds IS NULL;

UPDATE accounts
   SET next_rotation_at = COALESCE(last_rotated_at, created_at) + INTERVAL '30 days'
 WHERE purpose = 'managed'
   AND next_rotation_at IS NULL;
