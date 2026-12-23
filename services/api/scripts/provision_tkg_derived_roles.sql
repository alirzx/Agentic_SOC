-- Run as the schema owner after 094, 095, 098 and (when deployed) 101. Use existing role names.
-- Select renamed roles via aisoc.tkg_sync_role and aisoc.tkg_reconcile_role.
BEGIN;

DO $$
DECLARE
    sync_role text := nullif(current_setting('aisoc.tkg_sync_role',true),'');
    reconcile_role text := coalesce(nullif(current_setting('aisoc.tkg_reconcile_role',true),''),'aisoc_tkg_reconcile');
    runtime_role text;
BEGIN
    IF sync_role IS NULL THEN
        SELECT CASE count(*) WHEN 1 THEN min(rolname::text) END INTO sync_role
        FROM pg_roles WHERE rolname IN ('aisoc_tkg_worker','aisoc_tkg_sync');
    END IF;
    IF sync_role IS NULL OR sync_role !~ '^[a-z_][a-z0-9_]{0,62}$'
       OR reconcile_role !~ '^[a-z_][a-z0-9_]{0,62}$' OR sync_role=reconcile_role
       OR sync_role='aisoc_app' OR reconcile_role='aisoc_app' THEN
        RAISE EXCEPTION 'Select distinct existing TKG delivery roles using aisoc.tkg_sync_role and aisoc.tkg_reconcile_role';
    END IF;
    FOREACH runtime_role IN ARRAY ARRAY[sync_role,reconcile_role] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname=runtime_role AND NOT (rolsuper OR rolbypassrls))
            OR pg_has_role(runtime_role,'aisoc_app','MEMBER')
            OR EXISTS (SELECT 1 FROM pg_database WHERE datname=current_database()
                AND pg_has_role(runtime_role,datdba,'MEMBER'))
            OR EXISTS (SELECT 1 FROM pg_class c
                WHERE c.oid IN ('workspace_tkg_bindings'::regclass,'tkg_alert_deliveries'::regclass,'tkg_knowledge_deliveries'::regclass)
                  AND pg_has_role(runtime_role,c.relowner,'MEMBER')) THEN
            RAISE EXCEPTION 'TKG runtime role has unsafe ownership or inherited privileges: %', runtime_role;
        END IF;
    END LOOP;

    EXECUTE format($sql$GRANT USAGE ON SCHEMA public TO %1$I, %2$I$sql$, sync_role, reconcile_role);
    IF to_regclass('workspace_tkg_connector_owners') IS NOT NULL THEN
        EXECUTE format('GRANT SELECT(id,is_active) ON tenants TO %I', sync_role);
        EXECUTE format('GRANT SELECT(id,tenant_id,is_enabled) ON connectors TO %I', sync_role);
        DROP POLICY IF EXISTS tkg_sync_connectors ON connectors;
        EXECUTE format('CREATE POLICY tkg_sync_connectors ON connectors FOR SELECT TO %I USING (is_enabled)',sync_role);
        EXECUTE format('GRANT SELECT(retired) ON workspace_tkg_bindings TO %I', reconcile_role);
    END IF;
    EXECUTE format($sql$GRANT SELECT ON workspace_tkg_bindings TO %1$I$sql$, sync_role, reconcile_role);
    EXECUTE format($sql$GRANT SELECT (id,tenant_id,instance,kb_id,source_id,tkg_tenant,source_system,source_instance,connector_id,enabled)
    ON workspace_tkg_bindings TO %2$I$sql$, sync_role, reconcile_role);
    DROP POLICY IF EXISTS tkg_sync_bindings ON workspace_tkg_bindings;
    EXECUTE format($sql$CREATE POLICY tkg_sync_bindings ON workspace_tkg_bindings FOR SELECT TO %1$I USING (enabled)$sql$, sync_role, reconcile_role);
    DROP POLICY IF EXISTS tkg_reconcile_bindings ON workspace_tkg_bindings;
    EXECUTE format($sql$CREATE POLICY tkg_reconcile_bindings ON workspace_tkg_bindings FOR SELECT TO %2$I USING (enabled)$sql$, sync_role, reconcile_role);
    EXECUTE format($sql$GRANT SELECT ON tkg_alert_deliveries,tkg_knowledge_deliveries TO %1$I$sql$, sync_role, reconcile_role);
    EXECUTE format($sql$GRANT UPDATE (state,attempts,snapshot,payload,payload_hash,next_attempt,updated_at,error_code,
              receipt_id,receipt_status,receipt_delivery_state,receipt_accepted_at)
    ON tkg_alert_deliveries,tkg_knowledge_deliveries TO %1$I$sql$, sync_role, reconcile_role);
    -- Migration 101 is additive. Older installations can still provision the
    -- original roles before upgrading. Re-run this script after migration 101.
    IF EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid='workspace_tkg_bindings'::regclass
               AND attname='normalizer_retry_after' AND NOT attisdropped) THEN
        EXECUTE format($sql$GRANT UPDATE (normalizer_retry_after)
            ON workspace_tkg_bindings TO %I$sql$, sync_role);
        EXECUTE format($sql$GRANT UPDATE (normalizer_deferrals)
            ON tkg_alert_deliveries,tkg_knowledge_deliveries TO %I$sql$, sync_role);
        DROP POLICY IF EXISTS tkg_sync_normalizer_backoff ON workspace_tkg_bindings;
        EXECUTE format($sql$CREATE POLICY tkg_sync_normalizer_backoff
            ON workspace_tkg_bindings FOR UPDATE TO %I USING (enabled) WITH CHECK (enabled)$sql$, sync_role);
    END IF;
    IF to_regclass('workspace_tkg_connector_owners') IS NOT NULL THEN
        EXECUTE format('ALTER POLICY tkg_reconcile_bindings ON workspace_tkg_bindings USING (enabled OR retired)');
    END IF;
    DROP POLICY IF EXISTS tkg_sync_deliveries ON tkg_alert_deliveries;
    EXECUTE format($sql$CREATE POLICY tkg_sync_deliveries ON tkg_alert_deliveries TO %1$I USING (true) WITH CHECK (true)$sql$, sync_role, reconcile_role);
    DROP POLICY IF EXISTS tkg_sync_derived ON tkg_knowledge_deliveries;
    EXECUTE format($sql$CREATE POLICY tkg_sync_derived ON tkg_knowledge_deliveries TO %1$I USING (true) WITH CHECK (true)$sql$, sync_role, reconcile_role);
    EXECUTE format($sql$REVOKE ALL ON tkg_alert_deliveries,tkg_knowledge_deliveries FROM %2$I$sql$, sync_role, reconcile_role);
    EXECUTE format($sql$REVOKE SELECT (snapshot,payload,payload_hash), UPDATE (snapshot,payload,payload_hash)
    ON tkg_alert_deliveries,tkg_knowledge_deliveries FROM %2$I$sql$, sync_role, reconcile_role);
    EXECUTE format($sql$GRANT SELECT (id,tenant_id,binding_id,state,receipt_id,receipt_status,receipt_delivery_state,
              receipt_accepted_at,created_at,reconcile_after,reconcile_fence,reconcile_failures)
    ON tkg_alert_deliveries,tkg_knowledge_deliveries TO %2$I$sql$, sync_role, reconcile_role);
    EXECUTE format($sql$GRANT SELECT (record_kind) ON tkg_knowledge_deliveries TO %2$I$sql$, sync_role, reconcile_role);
    EXECUTE format($sql$GRANT UPDATE (state,receipt_status,receipt_delivery_state,updated_at,error_code,
              reconcile_after,reconcile_fence,reconcile_failures)
    ON tkg_alert_deliveries,tkg_knowledge_deliveries TO %2$I$sql$, sync_role, reconcile_role);
    DROP POLICY IF EXISTS tkg_reconcile_deliveries ON tkg_alert_deliveries;
    EXECUTE format($sql$CREATE POLICY tkg_reconcile_deliveries ON tkg_alert_deliveries TO %2$I
    USING (receipt_id IS NOT NULL AND state IN ('pending_materialization','bound','quarantined'))
    WITH CHECK (receipt_id IS NOT NULL AND state IN ('pending_materialization','bound','quarantined'))$sql$, sync_role, reconcile_role);
    DROP POLICY IF EXISTS tkg_reconcile_derived ON tkg_knowledge_deliveries;
    EXECUTE format($sql$CREATE POLICY tkg_reconcile_derived ON tkg_knowledge_deliveries TO %2$I
    USING (receipt_id IS NOT NULL AND state IN ('pending_materialization','bound','quarantined'))
    WITH CHECK (receipt_id IS NOT NULL AND state IN ('pending_materialization','bound','quarantined'))$sql$, sync_role, reconcile_role);

    IF has_column_privilege(reconcile_role,'tkg_alert_deliveries','payload','SELECT')
        OR has_column_privilege(reconcile_role,'tkg_knowledge_deliveries','snapshot','SELECT')
        OR has_column_privilege(reconcile_role,'tkg_knowledge_deliveries','payload','SELECT')
        OR has_column_privilege(reconcile_role,'tkg_alert_deliveries','snapshot','SELECT')
        OR has_any_column_privilege(reconcile_role,'alerts','SELECT') THEN
        RAISE EXCEPTION 'TKG reconciler has inherited access to delivery content';
    END IF;
END $$;

COMMIT;
