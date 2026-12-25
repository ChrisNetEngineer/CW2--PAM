ALTER TABLE platforms
  ADD COLUMN rotate_on_connect BOOLEAN NOT NULL DEFAULT TRUE;

UPDATE platforms
   SET rotate_on_connect = TRUE,
       rotation_enabled = TRUE,
       rotate_after_use = TRUE,
       rotation_interval_seconds = COALESCE(rotation_interval_seconds, 2592000),
       password_policy = '{
         "minLength": 24,
         "requireUpper": true,
         "requireLower": true,
         "requireDigit": true,
         "requireSymbol": true,
         "symbols": "-_",
         "excludeAmbiguous": true
       }'::jsonb
 WHERE adapter_key IN ('debian_ssh', 'debian_xrdp');
