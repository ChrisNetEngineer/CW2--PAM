DO $$
DECLARE
  rec RECORD;
BEGIN
  FOR rec IN
    SELECT conname
      FROM pg_constraint
     WHERE contype = 'f'
       AND conrelid = 'audit_events'::regclass
       AND confrelid IN (
         'safes'::regclass,
         'accounts'::regclass,
         'sessions'::regclass,
         'rotation_jobs'::regclass
       )
  LOOP
    EXECUTE format('ALTER TABLE audit_events DROP CONSTRAINT %I', rec.conname);
  END LOOP;
END $$;

ALTER TABLE audit_events
  ADD CONSTRAINT audit_events_safe_id_fkey
  FOREIGN KEY (safe_id) REFERENCES safes (id) ON DELETE SET NULL;

ALTER TABLE audit_events
  ADD CONSTRAINT audit_events_account_id_fkey
  FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE SET NULL;

ALTER TABLE audit_events
  ADD CONSTRAINT audit_events_session_id_fkey
  FOREIGN KEY (session_id) REFERENCES sessions (id) ON DELETE SET NULL;

ALTER TABLE audit_events
  ADD CONSTRAINT audit_events_job_id_fkey
  FOREIGN KEY (job_id) REFERENCES rotation_jobs (id) ON DELETE SET NULL;

ALTER TABLE sessions
  ALTER COLUMN account_id DROP NOT NULL;

ALTER TABLE sessions
  DROP CONSTRAINT sessions_account_id_fkey;

ALTER TABLE sessions
  ADD CONSTRAINT sessions_account_id_fkey
  FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE SET NULL;
