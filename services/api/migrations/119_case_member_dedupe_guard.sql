BEGIN;

-- Case-member dedupe: a cased alert may become funnel_stage='deduplicated'
-- only while the transaction holds the explicit aisoc.allow_case_dedupe flag.
-- Its case_id stays intact; it leaves aisoc_cases.alert_ids and becomes a
-- witness in case_dedup_witnesses.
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
       AND NEW.funnel_stage = 'deduplicated'
       AND current_setting('aisoc.allow_case_dedupe', true) IS DISTINCT FROM 'on' THEN
        RAISE EXCEPTION 'a cased alert cannot become funnel_stage=deduplicated without aisoc.allow_case_dedupe=on'
            USING ERRCODE = 'check_violation';
    END IF;

    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_alerts_case_membership_guard ON alerts;
CREATE TRIGGER trg_alerts_case_membership_guard
BEFORE UPDATE OF case_id, funnel_stage ON alerts
FOR EACH ROW EXECUTE FUNCTION enforce_alerts_case_membership_guard();

COMMIT;
