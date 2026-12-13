BEGIN;
-- Only the existing immutable event trigger may construct a derived delivery.
-- A ledger writer must never receive direct INSERT on frozen snapshots.
ALTER FUNCTION public.tkg_capture_triage() SECURITY DEFINER
 SET search_path=pg_catalog,public,pg_temp;
REVOKE ALL ON FUNCTION public.tkg_capture_triage() FROM PUBLIC,aisoc_app;
CREATE VIEW public.investigation_suppressions WITH (security_barrier=true) AS
 SELECT * FROM public.aisoc_outcome_suppressions WHERE tenant_id=public.current_tenant_id() WITH CHECK OPTION;
REVOKE ALL ON public.investigation_suppressions FROM PUBLIC,aisoc_app;
ALTER TABLE public.investigation_intents ADD COLUMN checkpoint_digest text;
COMMIT;
