BEGIN;
-- These source tables lack RLS. Expose only the columns needed in a scoped transaction.
CREATE VIEW public.investigation_cases WITH (security_barrier=true) AS
 SELECT id,tenant_id,title,severity,status,alert_ids FROM public.aisoc_cases
 WHERE tenant_id=public.current_tenant_id();
CREATE VIEW public.investigation_exclusions WITH (security_barrier=true) AS
 SELECT tenant_id,case_id,excluded_alert_ids FROM public.case_alert_scopes
 WHERE tenant_id=public.current_tenant_id();
CREATE VIEW public.investigation_members WITH (security_barrier=true) AS
 SELECT m.tenant_id,m.user_id,m.id,m.role AS membership,u.role FROM public.workspace_memberships m
 JOIN public.users u ON u.id=m.user_id WHERE m.tenant_id=public.current_tenant_id() AND u.is_active;
CREATE FUNCTION public.investigation_case_coverage(workspace uuid,target uuid)
RETURNS TABLE(binding_id uuid,state text) LANGUAGE sql STABLE SECURITY DEFINER
SET search_path=pg_catalog,public,pg_temp AS $$
 SELECT c.binding_id,c.state FROM public.tkg_case_delivery_coverage(workspace,target) c
 WHERE workspace=public.current_tenant_id()
$$;
CREATE VIEW public.investigation_costs WITH (security_barrier=true) AS
 SELECT * FROM public.aisoc_run_costs WHERE tenant_id=public.current_tenant_id()::text WITH CHECK OPTION;
CREATE VIEW public.investigation_cost_calls WITH (security_barrier=true) AS
 SELECT * FROM public.aisoc_run_cost_call_ids WHERE tenant_id=public.current_tenant_id()::text WITH CHECK OPTION;
REVOKE ALL ON public.investigation_cases,public.investigation_exclusions,public.investigation_members,
 public.investigation_costs,public.investigation_cost_calls FROM PUBLIC,aisoc_app;
REVOKE ALL ON FUNCTION public.investigation_case_coverage(uuid,uuid) FROM PUBLIC,aisoc_app;
COMMIT;
