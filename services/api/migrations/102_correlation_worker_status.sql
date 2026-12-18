-- 102_correlation_worker_status.sql
--
-- Durable observability ledger for the graph correlation worker.  This is
-- process-independent: an operator can distinguish a live worker, a failed
-- cycle, a stale heartbeat, a stopped process, or an intentionally disabled
-- worker even after the correlation HTTP process has restarted.

BEGIN;

CREATE TABLE IF NOT EXISTS correlation_worker_status (
    instance_id       TEXT        PRIMARY KEY,
    owner             TEXT        NOT NULL,
    status            TEXT        NOT NULL,
    worker_enabled    BOOLEAN     NOT NULL DEFAULT TRUE,
    poll_seconds      INTEGER     NOT NULL DEFAULT 60,
    lookback_hours    INTEGER     NOT NULL DEFAULT 72,
    last_seen_at      TIMESTAMPTZ,
    last_cycle_started_at TIMESTAMPTZ,
    last_cycle_completed_at TIMESTAMPTZ,
    last_success_at   TIMESTAMPTZ,
    last_error_at     TIMESTAMPTZ,
    last_error        TEXT,
    cycles_total      BIGINT      NOT NULL DEFAULT 0,
    cycles_failed     BIGINT      NOT NULL DEFAULT 0,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
          FROM pg_constraint
         WHERE conname = 'correlation_worker_status_status_check'
           AND conrelid = 'correlation_worker_status'::regclass
    ) THEN
        ALTER TABLE correlation_worker_status
            ADD CONSTRAINT correlation_worker_status_status_check
            CHECK (status IN ('started', 'healthy', 'degraded', 'stopped', 'disabled'));
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS ix_correlation_worker_status_seen
    ON correlation_worker_status (last_seen_at DESC);

CREATE INDEX IF NOT EXISTS ix_correlation_worker_status_state
    ON correlation_worker_status (status, updated_at DESC);

COMMENT ON TABLE correlation_worker_status IS
    'Durable correlation worker heartbeat and cycle outcome. Not tenant-private.';
COMMENT ON COLUMN correlation_worker_status.last_error IS
    'Sanitized, bounded correlation worker error summary.';

CREATE TABLE IF NOT EXISTS correlation_tenant_status (
    tenant_id             UUID        PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    instance_id           TEXT        NOT NULL REFERENCES correlation_worker_status(instance_id) ON DELETE CASCADE,
    last_cycle_started_at TIMESTAMPTZ,
    last_cycle_completed_at TIMESTAMPTZ,
    last_success_at       TIMESTAMPTZ,
    last_error_at         TIMESTAMPTZ,
    last_error            TEXT,
    alerts_claimed        INTEGER     NOT NULL DEFAULT 0,
    cases_created         INTEGER     NOT NULL DEFAULT 0,
    cases_reused          INTEGER     NOT NULL DEFAULT 0,
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS ix_correlation_tenant_status_instance
    ON correlation_tenant_status (instance_id, updated_at DESC);

CREATE INDEX IF NOT EXISTS ix_correlation_tenant_status_error
    ON correlation_tenant_status (last_error_at DESC)
    WHERE last_error_at IS NOT NULL;

COMMENT ON TABLE correlation_tenant_status IS
    'Per-tenant correlation cycle outcomes. tenant_id is mandatory for tenant isolation.';
COMMENT ON COLUMN correlation_tenant_status.last_error IS
    'Sanitized, bounded tenant correlation error summary.';

COMMIT;
