BEGIN;
ALTER TABLE tkg_alert_deliveries DROP CONSTRAINT tkg_alert_deliveries_producer_projection_version_check;
ALTER TABLE tkg_alert_deliveries ADD CHECK (producer_projection_version IN (1,2,3));
CREATE OR REPLACE FUNCTION tkg_capture_projection_version() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE original jsonb;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF OLD.producer_projection_version IS NOT NULL THEN
            NEW.producer_projection_version := OLD.producer_projection_version;
            RETURN NEW;
        END IF;
        original := OLD.snapshot;
    ELSE
        original := NEW.snapshot;
    END IF;
    NEW.producer_projection_version := CASE
        WHEN jsonb_typeof(original) <> 'object' OR original IS NULL THEN NULL
        WHEN original->'producer_projection_version' = '3'::jsonb THEN 3
        WHEN original->'producer_projection_version' = '2'::jsonb THEN 2
        WHEN NOT original ? 'producer_projection_version' THEN 1
        ELSE NULL END;
    RETURN NEW;
END $$;
CREATE OR REPLACE FUNCTION tkg_enqueue(a alerts, b workspace_tkg_bindings, producer_version integer) RETURNS void
LANGUAGE sql AS $$
    INSERT INTO tkg_alert_deliveries
      (tenant_id,alert_row_id,binding_id,kb_id,source_id,snapshot)
    SELECT a.tenant_id,a.id,b.id,b.kb_id,b.source_id,jsonb_build_object(
      'id',a.id,'title',a.title,'connector_id',a.connector_id,'connector_type',a.connector_type,
      'llm_payload',a.llm_payload,'source_event_ids',a.source_event_ids,
      'raw_event',a.raw_event,'rule_id',a.rule_id,'rule_name',a.rule_name,
      'ocsf_class_uid',a.ocsf_class_uid) ||
      CASE WHEN producer_version IN (2,3) THEN jsonb_build_object('producer_projection_version', producer_version) ELSE '{}'::jsonb END
    WHERE b.enabled AND a.tenant_id=b.tenant_id AND a.connector_id=b.connector_id
    ON CONFLICT (binding_id,alert_row_id) DO NOTHING
$$;
CREATE OR REPLACE FUNCTION tkg_enqueue(a alerts, b workspace_tkg_bindings) RETURNS void
LANGUAGE sql AS $$
    SELECT tkg_enqueue(a,b,1)
$$;

CREATE OR REPLACE FUNCTION tkg_after_alert_insert() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE previous_tenant text := current_setting('app.current_tenant_id', true);
BEGIN
    -- Internal writers may have no request context. Scope the outbox insert
    -- to the same tenant as the durable row and restore the caller's context.
    PERFORM set_config('app.current_tenant_id', NEW.tenant_id::text, true);
    PERFORM tkg_enqueue(NEW,b,3) FROM workspace_tkg_bindings b
     WHERE b.enabled AND b.auto_ingest AND b.tenant_id=NEW.tenant_id
       AND b.connector_id=NEW.connector_id;
    PERFORM set_config('app.current_tenant_id', COALESCE(previous_tenant, ''), true);
    RETURN NEW;
END $$;
COMMIT;
