-- psql -v workspace=UUID -v connector=UUID -f scripts/ops/audit_alert_content_shadow.sql
-- Bounded, metadata-only audit. Use an authorized read-only connection.
\set ON_ERROR_STOP on
BEGIN READ ONLY;
SET LOCAL statement_timeout = '10s';
WITH scoped AS (
  SELECT id, canonical_content_candidate, canonical_content_version, occurrence_count
  FROM alerts
  WHERE tenant_id=:'workspace'::uuid AND connector_id=:'connector'::uuid
    AND created_at >= now()-interval '30 days'
), shadow_groups AS (
  SELECT canonical_content_candidate, count(*) AS alert_rows
  FROM scoped WHERE canonical_content_candidate IS NOT NULL GROUP BY canonical_content_candidate
)
SELECT
    (SELECT count(*) FROM scoped) AS alerts_in_scope,
    (SELECT count(*) FROM shadow_groups WHERE alert_rows > 1) AS shadow_duplicate_groups,
    (SELECT coalesce(sum(alert_rows-1),0) FROM shadow_groups WHERE alert_rows > 1) AS shadow_additional_rows,
    (SELECT count(*) FROM scoped WHERE canonical_content_version='splunk-content-v1') AS content_canonical_alerts,
    (SELECT coalesce(sum(occurrence_count),0) FROM scoped WHERE canonical_content_version='splunk-content-v1') AS content_occurrences,
    (SELECT count(*) FROM tkg_alert_deliveries d JOIN scoped s ON s.id=d.alert_row_id
       WHERE d.tenant_id=:'workspace'::uuid) AS tkg_deliveries;
COMMIT;
