ALTER TABLE audit_events
  DROP CONSTRAINT audit_events_actor_id_fkey;

ALTER TABLE audit_events
  ADD CONSTRAINT audit_events_actor_id_fkey
  FOREIGN KEY (actor_id) REFERENCES users (id) ON DELETE SET NULL;

ALTER TABLE rotation_jobs
  DROP CONSTRAINT rotation_jobs_requested_by_fkey;

ALTER TABLE rotation_jobs
  ADD CONSTRAINT rotation_jobs_requested_by_fkey
  FOREIGN KEY (requested_by) REFERENCES users (id) ON DELETE SET NULL;
