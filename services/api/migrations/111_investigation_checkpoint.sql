BEGIN;
-- Only the existing immutable event trigger may construct a derived delivery.
-- A ledger writer must never receive direct INSERT on frozen snapshots.
REVOKE ALL ON FUNCTION public.tkg_capture_triage() FROM PUBLIC,aisoc_app;
DO $$
BEGIN
 IF EXISTS (SELECT FROM pg_trigger WHERE tgfoid='public.tkg_capture_triage()'::regprocedure
            AND (tgrelid<>'public.investigation_events'::regclass OR tgname<>'tkg_durable_triage')) THEN
    RAISE EXCEPTION 'Unexpected triage capture trigger';
 END IF;
END $$;
ALTER FUNCTION public.tkg_capture_triage() SECURITY DEFINER
 SET search_path=pg_catalog,public,pg_temp;
ALTER TABLE public.investigation_intents ADD COLUMN checkpoint_digest text;
COMMIT;
