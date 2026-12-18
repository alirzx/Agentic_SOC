BEGIN;

-- Membership guard: a cased alert can never lose its case_id or become a
-- deduplicated witness. Moving an alert between two Cases (merge/split/unmerge/
-- unsplit) stays allowed without any flag.
CREATE OR REPLACE FUNCTION enforce_alerts_case_membership_guard()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.case_id IS NOT NULL
       AND NEW.case_id IS NULL
       AND current_setting('aisoc.allow_case_unlink', true) IS DISTINCT FROM 'on' THEN
        RAISE EXCEPTION 'alerts.case_id cannot be cleared without aisoc.allow_case_unlink=on'
            USING ERRCODE = 'check_violation';
    END IF;

    IF OLD.case_id IS NOT NULL
       AND NEW.funnel_stage = 'deduplicated' THEN
        RAISE EXCEPTION 'a cased alert cannot become funnel_stage=deduplicated'
            USING ERRCODE = 'check_violation';
    END IF;

    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_alerts_case_membership_guard ON alerts;
CREATE TRIGGER trg_alerts_case_membership_guard
BEFORE UPDATE OF case_id, funnel_stage ON alerts
FOR EACH ROW EXECUTE FUNCTION enforce_alerts_case_membership_guard();

-- Delete guard: a Case with members or witnesses can only be deleted when the
-- caller explicitly opts in for the current transaction.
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
