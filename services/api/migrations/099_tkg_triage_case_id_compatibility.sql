BEGIN;

-- Migration 077 converts case_id to UUID on ledgers with no legacy case IDs.
-- Inspect the text representation so the trigger also supports ledgers that still store external case IDs.
CREATE OR REPLACE FUNCTION tkg_capture_triage() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    previous_tenant text := current_setting('app.current_tenant_id', true);
    canonical_verdict text := coalesce(NEW.payload->>'canonical_verdict', NEW.payload->>'verdict', '');
    source_tier text := substring(NEW.agent from length('auto_triage:')+1);
BEGIN
    IF NEW.agent NOT LIKE 'auto_triage:%'
       OR canonical_verdict NOT IN
          ('true_positive','benign_true_positive','false_positive','needs_review','benign')
       OR jsonb_typeof(NEW.payload->'confidence') IS DISTINCT FROM 'number' THEN
        RETURN NEW;
    END IF;
    IF (NEW.payload->>'confidence')::numeric NOT BETWEEN 0 AND 1 THEN
        RETURN NEW;
    END IF;
    PERFORM set_config('app.current_tenant_id',NEW.tenant_id::text,true);
    IF NOT EXISTS (SELECT 1 FROM workspace_tkg_bindings b WHERE b.tenant_id=NEW.tenant_id
                           AND b.enabled AND b.derived_knowledge AND b.source_system='splunk') THEN
        PERFORM set_config('app.current_tenant_id',coalesce(previous_tenant,''),true);
        RETURN NEW;
    END IF;
    INSERT INTO tkg_knowledge_deliveries
        (tenant_id,binding_id,kb_id,source_id,record_kind,record_id,revision_id,observed_at,required_alert_ids,snapshot)
    SELECT NEW.tenant_id,b.id,b.kb_id,b.source_id,'triage_decision',NEW.id,NEW.id,NEW.ts,ARRAY[a.id],
        jsonb_strip_nulls(jsonb_build_object(
          'decision_id',NEW.id,'alert_row_id',a.id,'investigation_run_id',NEW.run_id,
          'agent_id',NEW.agent,'tier',tkg_derived_text(source_tier,128),
          'verdict',canonical_verdict,'confidence',NEW.payload->'confidence',
          'confidence_semantics','soc_reported_score_0_1','decided_at',NEW.ts,
          'model_version',CASE WHEN source_tier='llm' THEN tkg_derived_text(NEW.payload->>'model_version',128) END,
          'decision_source',CASE WHEN source_tier IN ('llm','deterministic','cached','memory','override') THEN source_tier END,
          'auto_closed',NEW.payload->'auto_closed','associated_case_id',c.id,'revision',1))
    FROM investigation_runs r
    JOIN alerts a ON a.tenant_id=r.tenant_id AND a.id=CASE
        WHEN r.case_id::text ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        THEN r.case_id::uuid END
    JOIN workspace_tkg_bindings b ON b.tenant_id=a.tenant_id AND b.connector_id=a.connector_id
    LEFT JOIN aisoc_cases c ON c.id=a.case_id AND c.tenant_id=a.tenant_id
    WHERE r.id=NEW.run_id AND r.tenant_id=NEW.tenant_id
      AND a.connector_type='splunk' AND b.source_system='splunk' AND b.enabled AND b.derived_knowledge
    ON CONFLICT DO NOTHING;
    PERFORM set_config('app.current_tenant_id',coalesce(previous_tenant,''),true);
    RETURN NEW;
END $$;

COMMIT;
