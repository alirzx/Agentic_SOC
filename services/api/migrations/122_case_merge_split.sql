-- 122_case_merge_split.sql
-- Reversible, audited merge/split operations for aisoc_cases.

BEGIN;

ALTER TABLE aisoc_cases
    ADD COLUMN IF NOT EXISTS merge_state TEXT NOT NULL DEFAULT 'active',
    ADD COLUMN IF NOT EXISTS merged_into_case_id UUID REFERENCES aisoc_cases(id) ON DELETE RESTRICT,
    ADD COLUMN IF NOT EXISTS merged_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS merged_by TEXT,
    ADD COLUMN IF NOT EXISTS split_from_case_id UUID REFERENCES aisoc_cases(id) ON DELETE RESTRICT;

ALTER TABLE aisoc_cases DROP CONSTRAINT IF EXISTS ck_aisoc_cases_merge_state;
ALTER TABLE aisoc_cases
    ADD CONSTRAINT ck_aisoc_cases_merge_state
    CHECK (merge_state IN ('active', 'merged'));

ALTER TABLE aisoc_cases DROP CONSTRAINT IF EXISTS ck_aisoc_cases_merge_target;
ALTER TABLE aisoc_cases
    ADD CONSTRAINT ck_aisoc_cases_merge_target
    CHECK (
        (merge_state = 'active' AND merged_into_case_id IS NULL AND merged_at IS NULL)
        OR
        (merge_state = 'merged' AND merged_into_case_id IS NOT NULL AND merged_at IS NOT NULL)
    );

CREATE INDEX IF NOT EXISTS ix_aisoc_cases_merge_target
    ON aisoc_cases (tenant_id, merged_into_case_id)
    WHERE merged_into_case_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS ix_aisoc_cases_split_parent
    ON aisoc_cases (tenant_id, split_from_case_id)
    WHERE split_from_case_id IS NOT NULL;

-- A split child is still a manual case for audit purposes, but the more precise
-- origin is useful to the console and reports.
ALTER TABLE aisoc_cases DROP CONSTRAINT IF EXISTS ck_aisoc_cases_creation_method;
ALTER TABLE aisoc_cases
    ADD CONSTRAINT ck_aisoc_cases_creation_method
    CHECK (creation_method IN (
        'graph_correlation',
        'graph_correlation_manual',
        'agentic_funnel',
        'manual',
        'manual_split',
        'system'
    ));

CREATE TABLE IF NOT EXISTS case_merges (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id             UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    target_case_id        UUID NOT NULL REFERENCES aisoc_cases(id) ON DELETE RESTRICT,
    source_case_id        UUID NOT NULL REFERENCES aisoc_cases(id) ON DELETE RESTRICT,
    method                TEXT NOT NULL
                              CHECK (method IN ('manual', 'tkg_suggested', 'api')),
    reason                TEXT,
    expected_source_alerts INTEGER NOT NULL CHECK (expected_source_alerts >= 0),
    moved_alert_count     INTEGER NOT NULL CHECK (moved_alert_count >= 0),
    assessment            JSONB,
    snapshot              JSONB NOT NULL,
    merged_by             TEXT NOT NULL,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    undone_at             TIMESTAMPTZ,
    undone_by             TEXT,
    CONSTRAINT case_merges_distinct_cases CHECK (target_case_id <> source_case_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS case_merges_one_active_per_source
    ON case_merges (tenant_id, source_case_id)
    WHERE undone_at IS NULL;

CREATE INDEX IF NOT EXISTS case_merges_target
    ON case_merges (tenant_id, target_case_id, created_at DESC);

CREATE TABLE IF NOT EXISTS case_splits (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    parent_case_id  UUID NOT NULL REFERENCES aisoc_cases(id) ON DELETE RESTRICT,
    child_case_id   UUID NOT NULL REFERENCES aisoc_cases(id) ON DELETE RESTRICT,
    method          TEXT NOT NULL
                        CHECK (method IN ('manual', 'tkg_suggested', 'api')),
    reason          TEXT,
    moved_alert_ids UUID[] NOT NULL,
    proposal        JSONB,
    snapshot        JSONB NOT NULL,
    split_by        TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    undone_at       TIMESTAMPTZ,
    undone_by       TEXT,
    CONSTRAINT case_splits_distinct_cases CHECK (parent_case_id <> child_case_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS case_splits_one_active_per_child
    ON case_splits (tenant_id, child_case_id)
    WHERE undone_at IS NULL;

CREATE INDEX IF NOT EXISTS case_splits_parent
    ON case_splits (tenant_id, parent_case_id, created_at DESC);

CREATE TABLE IF NOT EXISTS case_merge_dismissals (
    tenant_id     UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    left_case_id  UUID NOT NULL REFERENCES aisoc_cases(id) ON DELETE CASCADE,
    right_case_id UUID NOT NULL REFERENCES aisoc_cases(id) ON DELETE CASCADE,
    dismissed_by  TEXT NOT NULL,
    dismissed_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL DEFAULT now() + interval '30 days',
    PRIMARY KEY (tenant_id, left_case_id, right_case_id),
    CONSTRAINT case_merge_dismissals_distinct_cases CHECK (left_case_id <> right_case_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS case_merge_dismissals_unordered
    ON case_merge_dismissals (
        tenant_id,
        least(left_case_id, right_case_id),
        greatest(left_case_id, right_case_id)
    );

CREATE TABLE IF NOT EXISTS case_merge_evidence (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    case_id             UUID NOT NULL REFERENCES aisoc_cases(id) ON DELETE CASCADE,
    counterpart_case_id UUID REFERENCES aisoc_cases(id) ON DELETE CASCADE,
    alert_id            UUID NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    role                TEXT NOT NULL
                            CHECK (role IN ('anchor', 'contested', 'full')),
    rule_name           TEXT,
    reason              TEXT,
    sent_at             TIMESTAMPTZ,
    resolve_status      TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS case_merge_evidence_case
    ON case_merge_evidence (tenant_id, case_id, created_at DESC);

COMMENT ON TABLE case_merges IS
    'Reversible audited movement of canonical alerts from one aisoc_cases row into another.';
COMMENT ON TABLE case_splits IS
    'Reversible audited movement of canonical alerts into child aisoc_cases rows.';
COMMENT ON TABLE case_merge_evidence IS
    'Read-only case-pair evidence sampling ledger; no ground-truth or preset data is stored.';

COMMIT;
