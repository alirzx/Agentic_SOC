BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'uq_alerts_id_tenant'
          AND conrelid = 'alerts'::regclass
    ) THEN
        ALTER TABLE alerts
            ADD CONSTRAINT uq_alerts_id_tenant UNIQUE (id, tenant_id);
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS correlation_rebuild_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    kind TEXT NOT NULL DEFAULT 'reset_rebuild',
    scope TEXT NOT NULL DEFAULT 'all_cases',
    requested_by UUID REFERENCES users(id) ON DELETE SET NULL,
    generation UUID NOT NULL,
    state TEXT NOT NULL,
    phase TEXT NOT NULL,
    recovery_action TEXT,
    confirmation_token_hash TEXT,
    confirmation_expires_at TIMESTAMPTZ,
    confirmation_phrase TEXT,
    phase_total INTEGER NOT NULL DEFAULT 0,
    phase_processed INTEGER NOT NULL DEFAULT 0,
    cancel_requested BOOLEAN NOT NULL DEFAULT FALSE,
    reset_started_at TIMESTAMPTZ,
    rebuild_started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    expected_case_count INTEGER NOT NULL DEFAULT 0,
    expected_alert_count INTEGER NOT NULL DEFAULT 0,
    eligible_alert_count INTEGER NOT NULL DEFAULT 0,
    archived_case_count INTEGER NOT NULL DEFAULT 0,
    deleted_case_count INTEGER NOT NULL DEFAULT 0,
    detached_alert_count INTEGER NOT NULL DEFAULT 0,
    total_items INTEGER NOT NULL DEFAULT 0,
    processed_items INTEGER NOT NULL DEFAULT 0,
    cased_items INTEGER NOT NULL DEFAULT 0,
    no_case_items INTEGER NOT NULL DEFAULT 0,
    deferred_items INTEGER NOT NULL DEFAULT 0,
    failed_items INTEGER NOT NULL DEFAULT 0,
    handed_off_items INTEGER NOT NULL DEFAULT 0,
    late_arrival_items INTEGER NOT NULL DEFAULT 0,
    cases_created INTEGER NOT NULL DEFAULT 0,
    cases_reused INTEGER NOT NULL DEFAULT 0,
    progress_percent INTEGER NOT NULL DEFAULT 0,
    current_batch INTEGER NOT NULL DEFAULT 0,
    current_alert_id UUID,
    summary JSONB,
    warnings JSONB NOT NULL DEFAULT '[]'::jsonb,
    error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_rebuild_jobs_id_tenant UNIQUE (id, tenant_id),
    CONSTRAINT ck_rebuild_kind CHECK (kind IN ('reset_rebuild','initial_build')),
    CONSTRAINT ck_rebuild_scope CHECK (scope IN ('all_cases','engine_untouched_only')),
    CONSTRAINT ck_rebuild_state CHECK (
        state IN ('preview','confirm_required','queued','running','completed',
                  'completed_with_warnings','failed','cancelled','cancelled_after_reset')
    ),
    CONSTRAINT ck_rebuild_phase CHECK (
        phase IN ('preview','queued','pausing','archiving','detaching','deleting','seeding',
                  'building','consolidating','recovery_required','finalizing','done')
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS correlation_rebuild_one_active_per_tenant
    ON correlation_rebuild_jobs (tenant_id)
    WHERE state NOT IN ('completed','completed_with_warnings','failed','cancelled','cancelled_after_reset');

CREATE TABLE IF NOT EXISTS correlation_rebuild_items (
    job_id UUID NOT NULL,
    tenant_id UUID NOT NULL,
    alert_id UUID NOT NULL,
    seq BIGINT NOT NULL,
    event_time TIMESTAMPTZ NOT NULL,
    event_time_source TEXT,
    source TEXT NOT NULL DEFAULT 'cohort',
    state TEXT NOT NULL DEFAULT 'pending',
    claimed_at TIMESTAMPTZ,
    claimed_by TEXT,
    lease_expires_at TIMESTAMPTZ,
    processed_at TIMESTAMPTZ,
    outcome TEXT,
    case_id UUID,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    PRIMARY KEY (job_id, alert_id),
    CONSTRAINT uq_rebuild_items_seq UNIQUE (job_id, seq),
    FOREIGN KEY (job_id, tenant_id)
        REFERENCES correlation_rebuild_jobs (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (alert_id, tenant_id)
        REFERENCES alerts (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT ck_rebuild_item_state CHECK (state IN ('pending','claimed','processed','failed')),
    CONSTRAINT ck_rebuild_item_source CHECK (source IN ('cohort','late_arrival'))
);

CREATE TABLE IF NOT EXISTS correlation_rebuild_phases (
    job_id UUID NOT NULL,
    tenant_id UUID NOT NULL,
    phase TEXT NOT NULL,
    unit TEXT NOT NULL,
    total INTEGER NOT NULL DEFAULT 0,
    processed INTEGER NOT NULL DEFAULT 0,
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    PRIMARY KEY (job_id, phase),
    FOREIGN KEY (job_id, tenant_id)
        REFERENCES correlation_rebuild_jobs (id, tenant_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_rebuild_items_cursor
    ON correlation_rebuild_items (job_id, state, seq)
    WHERE state IN ('pending','claimed');

CREATE TABLE IF NOT EXISTS correlation_rebuild_archives (
    job_id UUID NOT NULL,
    tenant_id UUID NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    payload BYTEA NOT NULL,
    payload_sha256 TEXT NOT NULL,
    encoding TEXT NOT NULL DEFAULT 'json.gz',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (job_id, resource_type, resource_id),
    FOREIGN KEY (job_id, tenant_id)
        REFERENCES correlation_rebuild_jobs (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS correlation_rebuild_alert_snapshots (
    job_id UUID NOT NULL,
    tenant_id UUID NOT NULL,
    alert_id UUID NOT NULL,
    pre_reset_state BYTEA NOT NULL,
    payload_sha256 TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (job_id, alert_id),
    FOREIGN KEY (job_id, tenant_id)
        REFERENCES correlation_rebuild_jobs (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (alert_id, tenant_id)
        REFERENCES alerts (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS correlation_human_constraint_groups (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    source TEXT NOT NULL,
    source_job_id UUID,
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_constraint_group_kind CHECK (kind IN ('must_link')),
    CONSTRAINT uq_constraint_group_tenant UNIQUE (id, tenant_id)
);

CREATE TABLE IF NOT EXISTS correlation_human_constraint_group_members (
    group_id UUID NOT NULL,
    tenant_id UUID NOT NULL,
    alert_id UUID NOT NULL,
    PRIMARY KEY (group_id, alert_id),
    FOREIGN KEY (group_id, tenant_id)
        REFERENCES correlation_human_constraint_groups (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (alert_id, tenant_id)
        REFERENCES alerts (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS correlation_human_constraints (
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    alert_a UUID NOT NULL,
    alert_b UUID NOT NULL,
    source TEXT NOT NULL,
    source_job_id UUID,
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, kind, alert_a, alert_b),
    CONSTRAINT ck_constraint_kind CHECK (kind IN ('must_link','cannot_link')),
    CONSTRAINT ck_constraint_order CHECK (alert_a < alert_b),
    FOREIGN KEY (alert_a, tenant_id) REFERENCES alerts (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (alert_b, tenant_id) REFERENCES alerts (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS correlation_tenant_controls (
    tenant_id UUID PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    reset_job_id UUID,
    worker_paused BOOLEAN NOT NULL DEFAULT FALSE,
    rebuild_generation UUID,
    pause_requested_at TIMESTAMPTZ,
    paused_confirmed_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (reset_job_id, tenant_id)
        REFERENCES correlation_rebuild_jobs (id, tenant_id) ON DELETE SET NULL
);


CREATE INDEX IF NOT EXISTS ix_rebuild_jobs_progress
    ON correlation_rebuild_jobs (tenant_id, state, updated_at DESC);
CREATE INDEX IF NOT EXISTS ix_rebuild_archives_job
    ON correlation_rebuild_archives (job_id, resource_type);
CREATE INDEX IF NOT EXISTS ix_rebuild_archives_expiry
    ON correlation_rebuild_archives (expires_at);
CREATE INDEX IF NOT EXISTS ix_rebuild_decisions
    ON correlation_decisions (tenant_id, rebuild_job_id)
    WHERE rebuild_job_id IS NOT NULL;

-- RLS for every new tenant-owned table.
ALTER TABLE correlation_rebuild_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE correlation_rebuild_jobs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON correlation_rebuild_jobs;
CREATE POLICY tenant_isolation ON correlation_rebuild_jobs
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE correlation_rebuild_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE correlation_rebuild_items FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON correlation_rebuild_items;
CREATE POLICY tenant_isolation ON correlation_rebuild_items
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE correlation_rebuild_archives ENABLE ROW LEVEL SECURITY;
ALTER TABLE correlation_rebuild_archives FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON correlation_rebuild_archives;
CREATE POLICY tenant_isolation ON correlation_rebuild_archives
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE correlation_rebuild_alert_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE correlation_rebuild_alert_snapshots FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON correlation_rebuild_alert_snapshots;
CREATE POLICY tenant_isolation ON correlation_rebuild_alert_snapshots
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE correlation_human_constraints ENABLE ROW LEVEL SECURITY;
ALTER TABLE correlation_human_constraints FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON correlation_human_constraints;
CREATE POLICY tenant_isolation ON correlation_human_constraints
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE correlation_rebuild_phases ENABLE ROW LEVEL SECURITY;
ALTER TABLE correlation_rebuild_phases FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON correlation_rebuild_phases;
CREATE POLICY tenant_isolation ON correlation_rebuild_phases
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE correlation_human_constraint_groups ENABLE ROW LEVEL SECURITY;
ALTER TABLE correlation_human_constraint_groups FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON correlation_human_constraint_groups;
CREATE POLICY tenant_isolation ON correlation_human_constraint_groups
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE correlation_human_constraint_group_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE correlation_human_constraint_group_members FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON correlation_human_constraint_group_members;
CREATE POLICY tenant_isolation ON correlation_human_constraint_group_members
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE correlation_tenant_controls ENABLE ROW LEVEL SECURITY;
ALTER TABLE correlation_tenant_controls FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON correlation_tenant_controls;
CREATE POLICY tenant_isolation ON correlation_tenant_controls
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);


-- Destructive permission for tenant-admins. Static role fallback is bootstrap-only;
-- DB-backed tenant RBAC remains the authoritative per-tenant gate.
INSERT INTO permissions (name, description, category)
VALUES ('correlation:reset', 'Archive, reset and rebuild all tenant Cases', 'cases')
ON CONFLICT (name) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
JOIN permissions p ON p.name = 'correlation:reset'
WHERE r.name IN ('admin','tenant_admin')
ON CONFLICT DO NOTHING;

COMMIT;
