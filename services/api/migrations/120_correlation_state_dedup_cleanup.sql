BEGIN;

-- `deduplicated` and `deduplicated_into_case` are not correlation outcomes:
-- dedup evidence is marked by funnel_stage='deduplicated' + canonical_alert_id
-- (and case_dedup_witnesses for case-member witnesses). Normalize legacy rows.
UPDATE alerts
   SET correlation_state = CASE WHEN case_id IS NOT NULL THEN 'cased' ELSE NULL END,
       updated_at = now()
 WHERE correlation_state IN ('deduplicated', 'deduplicated_into_case');

COMMENT ON COLUMN alerts.correlation_state IS
    'Engine outcome: claimed | cased | no_case | error | deferred | suppressed.';

COMMIT;
