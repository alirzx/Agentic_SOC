-- psql -X -v ON_ERROR_STOP=1 -v workspace=... -f scripts/a06_diagnostics.sql
-- Use an authorized reporting identity. No credentials, events or case content.
BEGIN READ ONLY;
SET LOCAL statement_timeout = '10s';
SELECT set_config('app.current_tenant_id', :'workspace', true),
       set_config('app.tenant_id', :'workspace', true);

WITH costs AS (
  SELECT run_id, sum(call_count) calls,
         sum(total_prompt_tokens + total_completion_tokens) split_tokens,
         sum(total_cost_usd) estimated_usd
  FROM investigation_costs
  GROUP BY run_id
), attempts AS (
  SELECT run_id, count(*) identities FROM investigation_cost_calls GROUP BY run_id
)
SELECT date_trunc('day', r.started_at) AS day, r.status, count(*) runs,
       count(*) FILTER (WHERE c.calls IS NULL) missing_cost_rollups,
       count(*) FILTER (WHERE c.calls IS DISTINCT FROM a.identities) call_mismatches,
       sum(r.total_tokens) ledger_tokens, sum(c.split_tokens) split_tokens,
       sum(c.estimated_usd) estimated_usd
FROM investigation_runs r
LEFT JOIN costs c ON c.run_id=r.id::text
LEFT JOIN attempts a ON a.run_id=r.id::text
WHERE r.tenant_id=public.current_tenant_id() AND r.started_at >= now()-interval '7 days'
GROUP BY 1,2 ORDER BY 1,2;

-- Canonical candidates only. Queue presence, policy and fusion dedup still apply.
WITH verdicts AS (
  SELECT DISTINCT r.case_id, r.completed_at
  FROM investigation_runs r
  WHERE r.tenant_id=public.current_tenant_id() AND r.status='completed'
    AND r.model_used LIKE 'kafka:auto_triage:%'
    AND EXISTS (SELECT 1 FROM investigation_events e
                WHERE (e.run_id,e.tenant_id)=(r.id,r.tenant_id) AND e.kind='triage_verdict')
), per_alert AS (
  SELECT case_id, max(completed_at) done FROM verdicts GROUP BY case_id
)
SELECT count(*) canonical,
       count(*) FILTER (WHERE done IS NULL) without_verdict,
       max(now()-a.created_at) FILTER (WHERE done IS NULL) oldest_without_verdict,
       count(*) FILTER (WHERE a.triage_lease_until > now()) active_leases,
       count(*) FILTER (WHERE a.triage_lease_until <= now()) expired_leases,
       sum(a.triage_ambiguous_reclaims) ambiguous_reclaims,
       count(*) FILTER (WHERE done >= now()-interval '1 hour') verdicts_last_hour
FROM alerts a LEFT JOIN per_alert ON per_alert.case_id=a.id
WHERE a.tenant_id=public.current_tenant_id() AND a.canonical_content_version='splunk-content-v1';
ROLLBACK;
