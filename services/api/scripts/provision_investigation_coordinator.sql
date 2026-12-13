-- Schema owner only. Set aisoc.coordinator_role to the existing dedicated Agents ledger writer.
DO $$
DECLARE rel text; worker text := current_setting('aisoc.coordinator_role',true);
BEGIN
    PERFORM set_config('search_path','pg_catalog,public,pg_temp',true);
    IF worker IS NULL OR worker !~ '^[a-z_][a-z0-9_]{0,62}$'
       OR NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname=worker AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication))
       OR EXISTS (SELECT 1 FROM pg_roles WHERE rolname IN
            ('aisoc_app','aisoc_tkg_sync','aisoc_tkg_worker','aisoc_tkg_reconcile')
            AND (pg_has_role(worker,oid,'MEMBER') OR pg_has_role(oid,worker,'MEMBER')))
       OR EXISTS (SELECT 1 FROM pg_class WHERE oid='investigation_intents'::regclass
                  AND pg_has_role(worker,relowner,'MEMBER'))
       OR EXISTS (SELECT FROM pg_database WHERE datname=current_database() AND pg_has_role(worker,datdba,'MEMBER'))
       OR EXISTS (SELECT FROM pg_auth_members WHERE member=worker::regrole)
       OR EXISTS (SELECT FROM pg_class WHERE relnamespace='public'::regnamespace AND relowner=worker::regrole)
       OR has_column_privilege(worker,'tkg_alert_deliveries','payload','SELECT')
       OR has_column_privilege(worker,'tkg_knowledge_deliveries','snapshot','SELECT')
       OR has_column_privilege(worker,'users','hashed_password','SELECT')
       OR has_column_privilege(worker,'aisoc_cases','title','SELECT')
       OR has_table_privilege(worker,'investigation_events','DELETE,UPDATE,TRUNCATE')
       OR has_schema_privilege(worker,'public','CREATE') THEN
        RAISE EXCEPTION 'Select a dedicated non-owner Agents writer';
    END IF;
    EXECUTE format('GRANT SELECT,INSERT,UPDATE(execution,knowledge,owner,generation,lease_until,
        ready_at,checkpoint_digest,admitted_wake,executor,picked_at,evaluated_at,activity,next_attempt,case_roots,attempts,checks,failures,context_digest,observed_at,dispatched_at,
        execution_deadline,finished_at,reason) ON public.investigation_intents TO %I',worker);
    EXECUTE format('REVOKE EXECUTE ON FUNCTION public.investigation_due_tenant() FROM %I',worker);
    EXECUTE format('GRANT EXECUTE ON FUNCTION public.investigation_pick(uuid[],boolean,integer,integer),
        public.investigation_case_coverage(uuid,uuid) TO %I',worker);
    EXECUTE format('GRANT SELECT,INSERT ON investigation_runs,investigation_events,investigation_artifacts TO %I',worker);
    EXECUTE format('GRANT UPDATE(status,error,iterations,total_tokens,total_cost_usd,model_used,completed_at)
        ON investigation_runs TO %I',worker);
    EXECUTE format('GRANT SELECT(id,tenant_id,title,severity,status,connector_id,connector_type,case_id,
        disposition,resolved_at,llm_payload,event_time,canonical_content_version,triage_lease_owner,triage_lease_until,
        triage_ambiguous_reclaims,funnel_stage), UPDATE(disposition,ai_score,ai_summary,ai_recommendations,
        status,resolved_at,funnel_stage,updated_at,triage_lease_owner,triage_lease_until,triage_ambiguous_reclaims)
        ON alerts TO %I',worker);
    EXECUTE format('GRANT SELECT ON investigation_cases,investigation_exclusions,investigation_members TO %I',worker);
    EXECUTE format('GRANT SELECT(id,is_active,slug,name) ON tenants TO %I',worker);
    EXECUTE format('GRANT SELECT ON roles,permissions,user_roles,role_permissions,workspace_tkg_bindings TO %I',worker);
    EXECUTE format('GRANT SELECT(id) ON runbook_tasks TO %I',worker);
    EXECUTE format('GRANT SELECT(tenant_id,binding_id,kb_id,source_id,alert_row_id,state,receipt_id)
        ON tkg_alert_deliveries TO %I',worker);
    EXECUTE format('GRANT INSERT ON investigation_suppressions,runbook_tasks TO %I',worker);
    EXECUTE format('GRANT SELECT,INSERT ON investigation_cost_calls,investigation_costs TO %I',worker);
    EXECUTE format('GRANT UPDATE(total_prompt_tokens,total_completion_tokens,total_cost_usd,total_latency_ms,
        call_count,recorded_at) ON investigation_costs TO %I',worker);
    -- Legacy policies permit a NULL context. Require a transaction tenant for this role.
    FOREACH rel IN ARRAY ARRAY['alerts','investigation_runs','investigation_events','investigation_artifacts',
                                'roles','runbook_tasks'] LOOP
        IF NOT EXISTS (SELECT FROM pg_policies WHERE schemaname='public' AND tablename=rel
                       AND policyname='coordinator_'||md5(worker)) THEN
            EXECUTE format('CREATE POLICY %I ON public.%I AS RESTRICTIVE TO %I
                USING (tenant_id=public.current_tenant_id()) WITH CHECK (tenant_id=public.current_tenant_id())',
                'coordinator_'||md5(worker),rel,worker);
        END IF;
    END LOOP;
END $$;
