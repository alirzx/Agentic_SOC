BEGIN;

-- Delete guard: a Case with members or witnesses can only be deleted when the
-- caller explicitly opts in for the current transaction.
--
-- The alert membership guard (trg_alerts_case_membership_guard) is defined
-- once in 134_case_member_dedupe_guard.sql, together with its
-- aisoc.allow_case_unlink / aisoc.allow_case_dedupe flags.
CREATE OR REPLACE FUNCTION enforce_aisoc_cases_delete_guard()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF current_setting('aisoc.allow_case_delete', true) IS DISTINCT FROM 'on' THEN
        IF EXISTS (
            SELECT 1 FROM alerts a
             WHERE a.tenant_id = OLD.tenant_id
               AND a.case_id = OLD.id
        ) OR EXISTS (
            SELECT 1 FROM case_dedup_witnesses w
             WHERE w.tenant_id = OLD.tenant_id
               AND w.case_id = OLD.id
        ) THEN
            RAISE EXCEPTION 'case % still has members or witnesses; set aisoc.allow_case_delete=on to delete it',
                OLD.id
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;

    RETURN OLD;
END
$$;

DROP TRIGGER IF EXISTS trg_cases_delete_guard ON aisoc_cases;
CREATE TRIGGER trg_cases_delete_guard
BEFORE DELETE ON aisoc_cases
FOR EACH ROW EXECUTE FUNCTION enforce_aisoc_cases_delete_guard();

COMMIT;
