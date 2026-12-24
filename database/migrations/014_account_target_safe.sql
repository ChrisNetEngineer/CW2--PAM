CREATE OR REPLACE FUNCTION enforce_account_target_safe()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
  target_safe UUID;
BEGIN
  SELECT safe_id
    INTO target_safe
    FROM target_servers
   WHERE id = NEW.target_id;

  IF target_safe IS NULL THEN
    RAISE EXCEPTION 'target % does not exist', NEW.target_id;
  END IF;

  IF target_safe <> NEW.safe_id THEN
    RAISE EXCEPTION 'account safe does not match target safe';
  END IF;

  RETURN NEW;
END;
$$;

CREATE TRIGGER accounts_target_safe_match
BEFORE INSERT OR UPDATE OF safe_id, target_id
ON accounts
FOR EACH ROW
EXECUTE FUNCTION enforce_account_target_safe();
