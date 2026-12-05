BEGIN;
ALTER TABLE workspace_tkg_bindings ADD COLUMN normalizer_retry_after timestamptz;
ALTER TABLE tkg_alert_deliveries ADD COLUMN normalizer_deferrals integer NOT NULL DEFAULT 0,
    ADD COLUMN producer_projection_version smallint CHECK (producer_projection_version IN (1,2));
ALTER TABLE tkg_knowledge_deliveries ADD COLUMN normalizer_deferrals integer NOT NULL DEFAULT 0;

-- Capture the enqueue decision even when a retained worker freezes the row.
-- Previously frozen rows have no reliable version marker.
CREATE FUNCTION tkg_capture_projection_version() RETURNS trigger LANGUAGE plpgsql AS $$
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
        WHEN original->'producer_projection_version' = '2'::jsonb THEN 2
        WHEN NOT original ? 'producer_projection_version' THEN 1
        ELSE NULL END;
    RETURN NEW;
END $$;
CREATE TRIGGER tkg_delivery_projection BEFORE INSERT OR UPDATE OF snapshot, producer_projection_version
    ON tkg_alert_deliveries FOR EACH ROW EXECUTE FUNCTION tkg_capture_projection_version();
CREATE TABLE tkg_delivery_recovery_audit (
    operation_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL, binding_id uuid NOT NULL, delivery_id uuid NOT NULL,
    operator_name text NOT NULL DEFAULT current_user, evidence_ref text NOT NULL,
    previous_error text NOT NULL, action text NOT NULL CHECK (action IN ('retry_scheduled','pending_materialization')),
    created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE tkg_delivery_recovery_audit ENABLE ROW LEVEL SECURITY;
CREATE POLICY tkg_recovery_workspace ON tkg_delivery_recovery_audit
    USING (tenant_id=NULLIF(current_setting('app.current_tenant_id', true),'')::uuid);
REVOKE ALL ON tkg_delivery_recovery_audit FROM PUBLIC, aisoc_app;
COMMIT;
