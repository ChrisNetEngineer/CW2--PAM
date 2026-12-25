ALTER TABLE accounts
  ADD COLUMN purpose VARCHAR(16) NOT NULL DEFAULT 'managed';

ALTER TABLE accounts
  ADD CONSTRAINT accounts_purpose_check CHECK (purpose IN ('managed', 'reconcile'));

CREATE UNIQUE INDEX accounts_one_reconcile_per_target_idx
  ON accounts (target_id)
  WHERE purpose = 'reconcile' AND status <> 'archived';

ALTER TABLE rotation_jobs
  DROP CONSTRAINT rotation_jobs_trigger_check;

ALTER TABLE rotation_jobs
  ADD CONSTRAINT rotation_jobs_trigger_check CHECK (
    trigger IN ('manual', 'post_session', 'scheduled', 'recovery', 'reconcile')
  );
