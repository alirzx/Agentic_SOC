BEGIN;
ALTER TABLE alerts ADD COLUMN canonical_content_version text,
    ADD COLUMN canonical_origin_occurrence text,
    ADD COLUMN canonical_content_candidate text;
ALTER TABLE alert_occurrences ADD COLUMN occurrence_key text;
CREATE UNIQUE INDEX alert_occurrences_content_replay
    ON alert_occurrences (tenant_id, alert_id, occurrence_key)
    WHERE occurrence_key IS NOT NULL;
CREATE INDEX alerts_content_shadow
    ON alerts (tenant_id, connector_id, canonical_content_candidate)
    WHERE canonical_content_candidate IS NOT NULL;
COMMIT;
