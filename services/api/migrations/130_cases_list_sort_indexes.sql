BEGIN;

-- Case list pagination hot-path indexes.

CREATE INDEX IF NOT EXISTS ix_aisoc_cases_tenant_updated
    ON aisoc_cases (tenant_id, updated_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS ix_aisoc_cases_tenant_created
    ON aisoc_cases (tenant_id, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS ix_alerts_tenant_case_canonical
    ON alerts (tenant_id, case_id, canonical_alert_id, funnel_stage)
    WHERE case_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS ix_case_observation_members_tenant_case_alert
    ON case_observation_members (tenant_id, case_id, alert_id);

COMMIT;
