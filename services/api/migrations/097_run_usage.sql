BEGIN;
-- A key and its corresponding aggregate increment are committed in one statement.
CREATE TABLE IF NOT EXISTS aisoc_run_cost_call_ids (
    tenant_id text NOT NULL, run_id text NOT NULL, call_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, run_id, call_id)
);
ALTER TABLE investigation_runs ALTER COLUMN total_cost_usd TYPE numeric(16,8);
COMMIT;
