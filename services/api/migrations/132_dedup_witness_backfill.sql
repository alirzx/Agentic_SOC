BEGIN;

-- Backfill case_dedup_witnesses from existing deduplicated alerts whose
-- canonical winner already belongs to a Case. Idempotent and non-destructive:
-- no alert case_id is cleared and no Case is deleted.
INSERT INTO case_dedup_witnesses (
    tenant_id,
    case_id,
    alert_id,
    canonical_alert_id,
    observation_key,
    attached_by,
    source
)
SELECT
    a.tenant_id,
    target.case_id,
    a.id,
    a.canonical_alert_id,
    (
        SELECT o.observation_key
          FROM correlation_observations o
         WHERE o.tenant_id = a.tenant_id
           AND a.id = ANY(o.alert_ids)
         ORDER BY o.observation_key
         LIMIT 1
    ),
    'backfill-117',
    'backfill'
FROM alerts a
JOIN LATERAL (
    SELECT COALESCE(
        w.case_id,
        (
            SELECT c.id
              FROM aisoc_cases c
             WHERE c.tenant_id = a.tenant_id
               AND a.canonical_alert_id = ANY(COALESCE(c.alert_ids, '{}'::uuid[]))
             ORDER BY c.opened_at NULLS LAST, c.id
             LIMIT 1
        )
    ) AS case_id
    FROM alerts w
    WHERE w.tenant_id = a.tenant_id
      AND w.id = a.canonical_alert_id
) target ON target.case_id IS NOT NULL
WHERE a.canonical_alert_id IS NOT NULL
  AND a.id <> a.canonical_alert_id
  AND (a.funnel_stage = 'deduplicated' OR a.case_id IS NULL)
ON CONFLICT (tenant_id, case_id, alert_id) DO NOTHING;

-- Cases left without any canonical member are flagged for review. They are
-- never deleted and their alerts are never detached.
UPDATE aisoc_cases c
   SET tags = COALESCE(c.tags, '{}'::jsonb)
              || '{"needs_review": true, "ungrouped": true}'::jsonb,
       updated_at = now()
 WHERE (c.created_by = 'correlation-engine'
        OR c.creation_method = 'graph_correlation')
   AND NOT EXISTS (
       SELECT 1
         FROM alerts a
        WHERE a.tenant_id = c.tenant_id
          AND a.case_id = c.id
          AND a.funnel_stage IS DISTINCT FROM 'deduplicated'
          AND a.funnel_stage IS DISTINCT FROM 'suppressed'
          AND a.canonical_alert_id IS NULL
   );

COMMIT;
