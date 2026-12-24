ALTER TABLE target_servers
  ADD COLUMN safe_id UUID REFERENCES safes (id);

UPDATE target_servers
   SET safe_id = (
     SELECT id
       FROM safes
      WHERE status = 'active'
      ORDER BY name ASC
      LIMIT 1
   )
 WHERE safe_id IS NULL;

ALTER TABLE target_servers
  ALTER COLUMN safe_id SET NOT NULL;

CREATE INDEX target_servers_safe_id_idx ON target_servers (safe_id);

DELETE FROM platforms
 WHERE adapter_key NOT IN ('debian_ssh', 'debian_xrdp')
   AND NOT EXISTS (
     SELECT 1 FROM target_servers WHERE target_servers.platform_id = platforms.id
   );
