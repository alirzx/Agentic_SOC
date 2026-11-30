-- Run as the schema owner after 094, 095 and 098. Provision the isolated
-- login roles separately. This script never changes credentials or membership.
BEGIN;

GRANT USAGE ON SCHEMA public TO aisoc_tkg_sync, aisoc_tkg_reconcile;
GRANT SELECT ON workspace_tkg_bindings TO aisoc_tkg_sync;
GRANT SELECT (id,tenant_id,instance,kb_id,source_id,tkg_tenant,source_system,source_instance,connector_id,enabled)
    ON workspace_tkg_bindings TO aisoc_tkg_reconcile;
DROP POLICY IF EXISTS tkg_sync_bindings ON workspace_tkg_bindings;
CREATE POLICY tkg_sync_bindings ON workspace_tkg_bindings FOR SELECT TO aisoc_tkg_sync USING (enabled);
DROP POLICY IF EXISTS tkg_reconcile_bindings ON workspace_tkg_bindings;
CREATE POLICY tkg_reconcile_bindings ON workspace_tkg_bindings FOR SELECT TO aisoc_tkg_reconcile USING (enabled);

GRANT SELECT ON tkg_alert_deliveries,tkg_knowledge_deliveries TO aisoc_tkg_sync;
GRANT UPDATE (state,attempts,snapshot,payload,payload_hash,next_attempt,updated_at,error_code,
              receipt_id,receipt_status,receipt_delivery_state,receipt_accepted_at)
    ON tkg_alert_deliveries,tkg_knowledge_deliveries TO aisoc_tkg_sync;
DROP POLICY IF EXISTS tkg_sync_deliveries ON tkg_alert_deliveries;
CREATE POLICY tkg_sync_deliveries ON tkg_alert_deliveries TO aisoc_tkg_sync USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS tkg_sync_derived ON tkg_knowledge_deliveries;
CREATE POLICY tkg_sync_derived ON tkg_knowledge_deliveries TO aisoc_tkg_sync USING (true) WITH CHECK (true);

REVOKE ALL ON tkg_alert_deliveries,tkg_knowledge_deliveries FROM aisoc_tkg_reconcile;
REVOKE SELECT (snapshot,payload,payload_hash), UPDATE (snapshot,payload,payload_hash)
    ON tkg_alert_deliveries,tkg_knowledge_deliveries FROM aisoc_tkg_reconcile;
GRANT SELECT (id,tenant_id,binding_id,state,receipt_id,receipt_status,receipt_delivery_state,
              receipt_accepted_at,created_at,reconcile_after,reconcile_fence,reconcile_failures)
    ON tkg_alert_deliveries,tkg_knowledge_deliveries TO aisoc_tkg_reconcile;
GRANT SELECT (record_kind) ON tkg_knowledge_deliveries TO aisoc_tkg_reconcile;
GRANT UPDATE (state,receipt_status,receipt_delivery_state,updated_at,error_code,
              reconcile_after,reconcile_fence,reconcile_failures)
    ON tkg_alert_deliveries,tkg_knowledge_deliveries TO aisoc_tkg_reconcile;
DROP POLICY IF EXISTS tkg_reconcile_deliveries ON tkg_alert_deliveries;
CREATE POLICY tkg_reconcile_deliveries ON tkg_alert_deliveries TO aisoc_tkg_reconcile
    USING (receipt_id IS NOT NULL AND state IN ('pending_materialization','bound','quarantined'))
    WITH CHECK (receipt_id IS NOT NULL AND state IN ('pending_materialization','bound','quarantined'));
DROP POLICY IF EXISTS tkg_reconcile_derived ON tkg_knowledge_deliveries;
CREATE POLICY tkg_reconcile_derived ON tkg_knowledge_deliveries TO aisoc_tkg_reconcile
    USING (receipt_id IS NOT NULL AND state IN ('pending_materialization','bound','quarantined'))
    WITH CHECK (receipt_id IS NOT NULL AND state IN ('pending_materialization','bound','quarantined'));

DO $$
DECLARE runtime_role text;
BEGIN
    FOREACH runtime_role IN ARRAY ARRAY['aisoc_tkg_sync','aisoc_tkg_reconcile'] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname=runtime_role AND (rolsuper OR rolbypassrls))
            OR pg_has_role(runtime_role,'aisoc_app','MEMBER')
            OR EXISTS (SELECT 1 FROM pg_class c
                WHERE c.oid IN ('workspace_tkg_bindings'::regclass,'tkg_alert_deliveries'::regclass,'tkg_knowledge_deliveries'::regclass)
                  AND pg_has_role(runtime_role,c.relowner,'MEMBER')) THEN
            RAISE EXCEPTION 'TKG runtime role has unsafe ownership or inherited privileges: %', runtime_role;
        END IF;
    END LOOP;
    IF has_column_privilege('aisoc_tkg_reconcile','tkg_alert_deliveries','payload','SELECT')
        OR has_column_privilege('aisoc_tkg_reconcile','tkg_knowledge_deliveries','snapshot','SELECT')
        OR has_column_privilege('aisoc_tkg_reconcile','tkg_knowledge_deliveries','payload','SELECT')
        OR has_column_privilege('aisoc_tkg_reconcile','tkg_alert_deliveries','snapshot','SELECT')
        OR has_any_column_privilege('aisoc_tkg_reconcile','alerts','SELECT') THEN
        RAISE EXCEPTION 'TKG reconciler has inherited access to delivery content';
    END IF;
END $$;

COMMIT;
