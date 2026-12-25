ALTER TABLE accounts
  ADD COLUMN access_start TIME,
  ADD COLUMN access_end TIME,
  ADD CONSTRAINT accounts_access_window_check CHECK (
    (access_start IS NULL AND access_end IS NULL)
    OR (access_start IS NOT NULL AND access_end IS NOT NULL AND access_start <> access_end)
  );
