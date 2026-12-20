BEGIN;

ALTER TABLE alerts
  ADD COLUMN IF NOT EXISTS correlation_evidence_version TEXT,
  ADD COLUMN IF NOT EXISTS correlation_no_case_at TIMESTAMPTZ;

UPDATE alerts
   SET correlation_evidence_version = '2.4.0',
       correlation_no_case_at = COALESCE(correlation_no_case_at, now()),
       correlation_owner = NULL,
       correlation_claimed_at = NULL,
       updated_at = now()
 WHERE correlation_state = 'no_case';

SELECT set_config('aisoc.allow_case_unlink', 'on', true);

UPDATE alerts
   SET case_id = NULL,
       funnel_stage = 'suppressed',
       correlation_state = 'suppressed',
       updated_at = now()
 WHERE case_id IS NOT NULL
   AND (
     disposition IN ('false_positive', 'benign', 'benign_true_positive')
     OR tags @> '["false_positive"]'::jsonb
     OR (
       jsonb_typeof(tags) = 'object'
       AND (
         COALESCE((tags->>'false_positive')::boolean, false)
         OR EXISTS (
           SELECT 1
             FROM jsonb_array_elements_text(COALESCE(tags->'labels', '[]'::jsonb)) AS label(value)
            WHERE label.value = 'false_positive'
         )
       )
     )
   );

UPDATE aisoc_cases c
   SET alert_ids = COALESCE(
         ARRAY(
           SELECT DISTINCT t.x
             FROM unnest(COALESCE(c.alert_ids, '{}'::uuid[])) AS t(x)
            WHERE NOT EXISTS (
              SELECT 1
                FROM alerts a
               WHERE a.tenant_id = c.tenant_id
                 AND a.id = t.x
                 AND a.correlation_state = 'suppressed'
            )
         ),
         '{}'::uuid[]
       ),
       updated_at = now()
 WHERE c.alert_ids IS NOT NULL
   AND cardinality(c.alert_ids) > 0;

COMMIT;

BEGIN;

CREATE INDEX IF NOT EXISTS ix_alerts_correlation_no_case_evidence
  ON alerts (tenant_id, correlation_evidence_version, correlation_no_case_at)
  WHERE correlation_state = 'no_case';

COMMENT ON COLUMN alerts.correlation_evidence_version IS
  'Correlation normalizer/catalog evidence version that produced the terminal no-case decision.';

COMMENT ON COLUMN alerts.correlation_no_case_at IS
  'Timestamp when the alert received a terminal no-case correlation decision.';

CREATE INDEX IF NOT EXISTS ix_correlation_observations_role
  ON correlation_observations (tenant_id, role)
  WHERE role IS NOT NULL;

CREATE OR REPLACE VIEW correlation_role_coverage AS
SELECT
    COUNT(*) AS catalog_rule_count,
    COUNT(*) FILTER (WHERE role_family IS NOT NULL OR c2_family IS NOT NULL) AS catalog_mapped_rule_count,
    COUNT(*) FILTER (WHERE role_family IS NULL AND c2_family IS NULL) AS catalog_unmapped_rule_count,
    ROUND(
        100.0 * COUNT(*) FILTER (WHERE role_family IS NOT NULL OR c2_family IS NOT NULL) /
        NULLIF(COUNT(*), 0),
        2
    ) AS catalog_coverage_pct
FROM correlation_rule_catalog
WHERE source = 'security_content'
  AND scope = 'global';

COMMENT ON VIEW correlation_role_coverage IS
  'Global catalog role coverage. It excludes tenant runtime/operator overrides.';

COMMIT;
