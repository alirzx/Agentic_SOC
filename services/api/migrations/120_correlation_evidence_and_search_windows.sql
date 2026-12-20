BEGIN;

ALTER TABLE alerts
  ADD COLUMN IF NOT EXISTS correlation_decision_reason TEXT,
  ADD COLUMN IF NOT EXISTS correlation_retry_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS correlation_retry_count INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS correlation_evidence_fingerprint TEXT;

ALTER TABLE correlation_observations
  ADD COLUMN IF NOT EXISTS search_windows JSONB NOT NULL DEFAULT '[]'::jsonb;

UPDATE alerts
SET correlation_decision_reason = CASE
      WHEN correlation_decision_reason IS NOT NULL THEN correlation_decision_reason
      WHEN correlation_state = 'no_case' THEN 'legacy_no_case_backfill'
      WHEN correlation_state = 'deferred' THEN 'deferred_backfill'
      ELSE NULL
    END,
    correlation_retry_count = GREATEST(COALESCE(correlation_retry_count, 0), 0),
    correlation_evidence_fingerprint = COALESCE(
      NULLIF(correlation_evidence_fingerprint, ''),
      md5(concat_ws('|', id::text, COALESCE(correlation_evidence_version, ''),
                    COALESCE(correlation_state, ''), COALESCE(funnel_stage, '')))
    )
WHERE correlation_decision_reason IS NULL
   OR correlation_retry_count IS NULL
   OR correlation_evidence_fingerprint IS NULL;

UPDATE alerts
SET correlation_retry_at = NULL
WHERE correlation_state IN ('cased', 'suppressed')
   OR case_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS ix_alerts_correlation_retry
  ON alerts (tenant_id, correlation_retry_at)
  WHERE correlation_state = 'deferred';

CREATE INDEX IF NOT EXISTS ix_alerts_correlation_evidence_fingerprint
  ON alerts (tenant_id, correlation_evidence_fingerprint)
  WHERE correlation_evidence_fingerprint IS NOT NULL;

CREATE INDEX IF NOT EXISTS ix_correlation_observations_search_windows
  ON correlation_observations USING GIN (search_windows)
  WHERE search_windows IS NOT NULL;

COMMENT ON COLUMN alerts.correlation_decision_reason IS
  'Terminal or recoverable correlation decision reason; deferred rows are retryable.';
COMMENT ON COLUMN alerts.correlation_retry_at IS
  'Earliest time a recoverable correlation decision may be reclaimed.';
COMMENT ON COLUMN alerts.correlation_retry_count IS
  'Bounded recoverable retry count for the current evidence decision.';
COMMENT ON COLUMN alerts.correlation_evidence_fingerprint IS
  'Evidence-derived fingerprint of the decision; not a normalizer-version-only marker.';
COMMENT ON COLUMN correlation_observations.search_windows IS
  'Observability-only absolute Splunk search-window provenance with score contribution fixed to zero.';

COMMIT;
