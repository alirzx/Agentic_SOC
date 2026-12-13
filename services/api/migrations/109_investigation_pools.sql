BEGIN;
ALTER TABLE investigation_intents
 ADD COLUMN ready_at timestamptz,
 ADD COLUMN admitted_wake bigint,
 ADD COLUMN executor boolean NOT NULL DEFAULT false,
 ADD COLUMN picked_at timestamptz, ADD COLUMN evaluated_at timestamptz,
 ADD COLUMN activity jsonb NOT NULL DEFAULT '[]' CHECK(jsonb_array_length(activity)<=64);
CREATE INDEX investigation_turn ON investigation_intents(tenant_id,picked_at DESC)
 WHERE picked_at IS NOT NULL;
CREATE INDEX investigation_evaluation_turn ON investigation_intents(tenant_id,evaluated_at DESC) WHERE evaluated_at IS NOT NULL;
-- The caller holds the admission lock until its tenant-scoped claim commits.
CREATE FUNCTION public.investigation_pick(allowed uuid[],slot boolean,capacity integer,quota integer)
RETURNS TABLE(workspace uuid,job uuid) LANGUAGE sql SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
 WITH live AS MATERIALIZED (
 SELECT tenant_id FROM public.investigation_intents
 WHERE execution IN ('checking','running') AND lease_until>clock_timestamp() AND executor=slot)
 SELECT i.tenant_id,i.id FROM public.investigation_intents i
 WHERE i.tenant_id=ANY(allowed) AND i.next_attempt<=now()
 AND i.execution IN ('requested','retry_pending','waiting','checking','running')
 AND (lease_until IS NULL OR lease_until<=now())
 AND (i.ready_at IS NOT NULL AND i.admitted_wake=i.wake AND i.execution='waiting')=slot
 AND (SELECT count(*) FROM live)<capacity
 AND (SELECT count(*) FROM live WHERE tenant_id=i.tenant_id)<quota
 ORDER BY (SELECT CASE WHEN slot THEN max(p.picked_at) ELSE max(p.evaluated_at) END FROM public.investigation_intents p
           WHERE p.tenant_id=i.tenant_id) NULLS FIRST,
 i.next_attempt-CASE severity WHEN 'critical' THEN interval '20 seconds'
 WHEN 'high' THEN interval '10 seconds' ELSE interval '0 seconds' END,i.id LIMIT 1
$$;
REVOKE ALL ON FUNCTION public.investigation_pick(uuid[],boolean,integer,integer) FROM PUBLIC;
COMMIT;
