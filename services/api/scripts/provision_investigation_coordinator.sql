-- Schema owner only. Set aisoc.coordinator_role to the existing dedicated Agents ledger writer.
DO $$
DECLARE worker text := current_setting('aisoc.coordinator_role',true);
BEGIN
    IF worker IS NULL OR worker !~ '^[a-z_][a-z0-9_]{0,62}$'
       OR NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname=worker AND NOT (rolsuper OR rolbypassrls))
       OR EXISTS (SELECT 1 FROM pg_roles WHERE rolname IN
            ('aisoc_app','aisoc_tkg_sync','aisoc_tkg_worker','aisoc_tkg_reconcile')
            AND (pg_has_role(worker,oid,'MEMBER') OR pg_has_role(oid,worker,'MEMBER')))
       OR EXISTS (SELECT 1 FROM pg_class WHERE oid='investigation_intents'::regclass
                  AND pg_has_role(worker,relowner,'MEMBER'))
       OR NOT has_table_privilege(worker,'investigation_runs','INSERT') THEN
        RAISE EXCEPTION 'Select a dedicated non-owner Agents writer';
    END IF;
    EXECUTE format('GRANT SELECT,INSERT,UPDATE(execution,knowledge,owner,generation,lease_until,
        next_attempt,case_roots,attempts,checks,failures,context_digest,observed_at,dispatched_at,
        execution_deadline,finished_at,reason) ON public.investigation_intents TO %I',worker);
    EXECUTE format('GRANT EXECUTE ON FUNCTION public.investigation_due_tenant() TO %I',worker);
END $$;
