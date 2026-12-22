BEGIN;

-- Correlation rebuild hot-path indexes

CREATE INDEX IF NOT EXISTS ix_alerts_rebuild_candidate
    ON alerts (tenant_id, canonical_alert_id, funnel_stage, correlation_state, disposition, event_time DESC, id)
    WHERE llm_payload IS NOT NULL;

CREATE INDEX IF NOT EXISTS ix_alerts_rebuild_tenant_case
    ON alerts (tenant_id, case_id, id)
    WHERE case_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS ix_aisoc_cases_rebuild_engine_active
    ON aisoc_cases (tenant_id, merge_state, status, created_by)
    WHERE merge_state = 'active';

CREATE INDEX IF NOT EXISTS ix_aisoc_cases_rebuild_lineage
    ON aisoc_cases (tenant_id, merged_into_case_id, split_from_case_id)
    WHERE merged_into_case_id IS NOT NULL OR split_from_case_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS ix_rebuild_items_tenant_cursor
    ON correlation_rebuild_items (tenant_id, job_id, state, seq)
    WHERE state IN ('pending', 'claimed');

CREATE INDEX IF NOT EXISTS ix_rebuild_jobs_tenant_active
    ON correlation_rebuild_jobs (tenant_id, state, phase, updated_at DESC);

COMMIT;
