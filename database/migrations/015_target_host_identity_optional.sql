ALTER TABLE target_servers
  ALTER COLUMN host_identity DROP NOT NULL;

ALTER TABLE target_servers
  DROP CONSTRAINT target_servers_host_identity_length;

ALTER TABLE target_servers
  ADD CONSTRAINT target_servers_host_identity_length
  CHECK (host_identity IS NULL OR char_length(host_identity) BETWEEN 1 AND 255);
