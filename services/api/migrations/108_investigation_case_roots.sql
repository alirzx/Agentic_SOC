BEGIN;
-- Only the minimum prerequisite roots need to wake a Case. No payload reads.
ALTER TABLE public.investigation_intents ADD COLUMN case_roots uuid[] NOT NULL
    DEFAULT '{}' CHECK (cardinality(case_roots)<=2);
CREATE INDEX investigation_case_root_wake ON public.investigation_intents
    USING gin(case_roots) WHERE subject_kind='case' AND execution IN ('waiting','checking');
CREATE FUNCTION public.investigation_case_root_signal() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
    IF TG_OP='UPDATE' AND (OLD.state,OLD.receipt_id) IS NOT DISTINCT FROM (NEW.state,NEW.receipt_id)
        THEN RETURN NEW; END IF;
    UPDATE public.investigation_intents SET wake=wake+1,
        next_attempt=CASE WHEN owner IS NULL THEN now() ELSE next_attempt END
    WHERE tenant_id=NEW.tenant_id AND subject_kind='case' AND execution IN ('waiting','checking')
        AND case_roots @> ARRAY[NEW.alert_row_id] AND NEW.binding_id=ANY(binding_ids);
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION public.investigation_case_root_signal() FROM PUBLIC;
CREATE TRIGGER investigation_case_root_change AFTER INSERT OR UPDATE OF state,receipt_id
    ON public.tkg_alert_deliveries FOR EACH ROW EXECUTE FUNCTION public.investigation_case_root_signal();
COMMIT;
