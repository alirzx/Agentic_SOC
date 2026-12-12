BEGIN;
-- Return only the next tenant. All claims and results remain under ordinary RLS.
CREATE FUNCTION public.investigation_due_tenant() RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $$
    SELECT i.tenant_id FROM public.investigation_intents i
    WHERE execution IN ('requested','waiting','retry_pending','checking','running')
      AND next_attempt<=now() AND (lease_until IS NULL OR lease_until<=now())
      AND NOT EXISTS (SELECT 1 FROM public.investigation_intents x WHERE x.tenant_id=i.tenant_id
          AND x.execution IN ('running','checking') AND x.lease_until>now())
    ORDER BY next_attempt - CASE severity WHEN 'critical' THEN interval '20 seconds'
        WHEN 'high' THEN interval '10 seconds' ELSE interval '0 seconds' END,id LIMIT 1
$$;
REVOKE ALL ON FUNCTION public.investigation_due_tenant() FROM PUBLIC,aisoc_app;
ALTER TABLE investigation_intents ADD COLUMN failures integer NOT NULL DEFAULT 0;
COMMIT;
