BEGIN;

CREATE TABLE IF NOT EXISTS correlation_observation_token_index (
    tenant_id UUID NOT NULL,
    token TEXT NOT NULL,
    observation_key TEXT NOT NULL,
    alert_count INTEGER NOT NULL DEFAULT 1 CHECK (alert_count >= 0),
    first_seen TIMESTAMPTZ,
    last_seen TIMESTAMPTZ,
    normalizer_version TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, token, observation_key),
    FOREIGN KEY (tenant_id, observation_key)
        REFERENCES correlation_observations(tenant_id, observation_key)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_correlation_token_lookup
    ON correlation_observation_token_index
    (tenant_id, token, last_seen DESC, observation_key);

CREATE TABLE IF NOT EXISTS correlation_reassessment_queue (
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    alert_id UUID NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    trigger_fingerprint TEXT NOT NULL,
    trigger_observation_key TEXT NOT NULL,
    trigger_tokens JSONB NOT NULL DEFAULT '[]'::jsonb,
    priority INTEGER NOT NULL DEFAULT 0,
    available_at TIMESTAMPTZ NOT NULL,
    claimed_at TIMESTAMPTZ,
    claimed_by TEXT,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    state TEXT NOT NULL DEFAULT 'pending',
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, alert_id),
    CONSTRAINT ck_correlation_reassessment_state
        CHECK (state IN ('pending','claimed','completed','deferred','failed')),
    CONSTRAINT ck_correlation_reassessment_claim
        CHECK (
            (state <> 'claimed' AND claimed_at IS NULL AND claimed_by IS NULL)
            OR (state = 'claimed' AND claimed_at IS NOT NULL AND claimed_by IS NOT NULL)
        )
);

CREATE INDEX IF NOT EXISTS ix_correlation_reassessment_ready
    ON correlation_reassessment_queue
    (tenant_id, state, available_at, priority DESC, alert_id)
    WHERE state IN ('pending','deferred');

CREATE INDEX IF NOT EXISTS ix_correlation_reassessment_claims
    ON correlation_reassessment_queue
    (tenant_id, claimed_at, claimed_by)
    WHERE state = 'claimed';

CREATE TABLE IF NOT EXISTS correlation_decisions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    alert_id UUID NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    observation_key TEXT,
    lane TEXT NOT NULL,
    mode TEXT NOT NULL,
    decision TEXT NOT NULL,
    tier TEXT,
    target_case_id UUID REFERENCES aisoc_cases(id) ON DELETE SET NULL,
    candidate_cases JSONB NOT NULL DEFAULT '[]'::jsonb,
    score INTEGER,
    l1 INTEGER,
    l2 INTEGER,
    l3 INTEGER,
    shared_tokens JSONB NOT NULL DEFAULT '[]'::jsonb,
    evidence_families JSONB NOT NULL DEFAULT '[]'::jsonb,
    evidence_family_count INTEGER NOT NULL DEFAULT 0,
    candidate_count INTEGER NOT NULL DEFAULT 0,
    candidate_cap INTEGER,
    winner_margin INTEGER,
    override_reason TEXT,
    campaign_key TEXT,
    case_theme TEXT,
    rebuild_job_id UUID,
    veto TEXT,
    margin INTEGER,
    reason_code TEXT,
    event_time_source TEXT,
    normalizer_version TEXT,
    catalog_version TEXT,
    evidence_fingerprint TEXT,
    budget_truncated BOOLEAN NOT NULL DEFAULT FALSE,
    worker_id TEXT,
    decided_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_correlation_decision_lane
        CHECK (lane IN ('new','active_case','reconsider','rebuild','signal')),
    CONSTRAINT ck_correlation_decision_mode
        CHECK (mode IN ('shadow','enforce')),
    CONSTRAINT ck_correlation_decision_result
        CHECK (decision IN ('attach','candidate','new_component','no_case','defer','skip'))
);

CREATE INDEX IF NOT EXISTS ix_correlation_decisions_tenant_time
    ON correlation_decisions (tenant_id, decided_at DESC);

CREATE INDEX IF NOT EXISTS ix_correlation_decisions_alert
    ON correlation_decisions (tenant_id, alert_id, decided_at DESC);

CREATE INDEX IF NOT EXISTS ix_correlation_decisions_case
    ON correlation_decisions (tenant_id, target_case_id, decided_at DESC)
    WHERE target_case_id IS NOT NULL;

CREATE OR REPLACE FUNCTION sync_correlation_observation_token_index()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        DELETE FROM correlation_observation_token_index
         WHERE tenant_id = OLD.tenant_id
           AND observation_key = OLD.observation_key;
    END IF;

    INSERT INTO correlation_observation_token_index
        (tenant_id, token, observation_key, alert_count, first_seen, last_seen,
         normalizer_version, updated_at)
    SELECT NEW.tenant_id,
           token_value,
           NEW.observation_key,
           cardinality(COALESCE(NEW.alert_ids, ARRAY[]::UUID[])),
           NEW.first_seen,
           NEW.last_seen,
           COALESCE(NEW.normalizer_version, ''),
           now()
      FROM jsonb_array_elements_text(COALESCE(NEW.tokens, '[]'::jsonb)) token_value
     WHERE NULLIF(trim(token_value), '') IS NOT NULL
    ON CONFLICT (tenant_id, token, observation_key) DO UPDATE
       SET alert_count = EXCLUDED.alert_count,
           first_seen = EXCLUDED.first_seen,
           last_seen = EXCLUDED.last_seen,
           normalizer_version = EXCLUDED.normalizer_version,
           updated_at = EXCLUDED.updated_at;

    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_sync_correlation_observation_token_index
    ON correlation_observations;
CREATE TRIGGER trg_sync_correlation_observation_token_index
AFTER INSERT OR UPDATE OF tokens, alert_ids, first_seen, last_seen, normalizer_version
    ON correlation_observations
FOR EACH ROW EXECUTE FUNCTION sync_correlation_observation_token_index();

INSERT INTO correlation_observation_token_index
    (tenant_id, token, observation_key, alert_count, first_seen, last_seen,
     normalizer_version, updated_at)
SELECT o.tenant_id,
       token_value,
       o.observation_key,
       cardinality(COALESCE(o.alert_ids, ARRAY[]::UUID[])),
       o.first_seen,
       o.last_seen,
       COALESCE(o.normalizer_version, ''),
       now()
  FROM correlation_observations o
 CROSS JOIN LATERAL jsonb_array_elements_text(COALESCE(o.tokens, '[]'::jsonb)) token_value
 WHERE NULLIF(trim(token_value), '') IS NOT NULL
ON CONFLICT (tenant_id, token, observation_key) DO UPDATE
   SET alert_count = EXCLUDED.alert_count,
       first_seen = EXCLUDED.first_seen,
       last_seen = EXCLUDED.last_seen,
       normalizer_version = EXCLUDED.normalizer_version,
       updated_at = EXCLUDED.updated_at;

COMMENT ON TABLE correlation_observation_token_index IS
    'Tenant-scoped durable token-to-observation lookup for bounded streaming correlation.';
COMMENT ON TABLE correlation_reassessment_queue IS
    'Event-triggered historical no_case work queue; one durable row per alert.';
ALTER TABLE correlation_worker_status
    ADD COLUMN IF NOT EXISTS runtime_config JSONB NOT NULL DEFAULT '{}'::jsonb;

COMMENT ON COLUMN correlation_worker_status.runtime_config IS
    'Non-secret runtime correlation settings used by health/UI observability.';
COMMENT ON TABLE correlation_decisions IS
    'Auditable shadow/enforce correlation decisions; it does not own Case membership.';

COMMIT;
