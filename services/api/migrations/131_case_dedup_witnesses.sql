BEGIN;

-- Case <-> dedup-witness links.
--
-- A witness is a soft-deduplicated (loser) alert whose canonical winner belongs
-- to a Case. It is not a canonical Case member and is excluded from
-- aisoc_cases.alert_ids. When a cased alert is later deduplicated, alerts.case_id
-- remains set as the witness ownership reference (see migration 134).
-- This table is the source of truth for the "Hide dedup" / "Dedup hidden" toggle.
CREATE TABLE IF NOT EXISTS case_dedup_witnesses (
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    case_id UUID NOT NULL REFERENCES aisoc_cases(id) ON DELETE CASCADE,
    alert_id UUID NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    canonical_alert_id UUID NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    observation_key TEXT,
    attached_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    attached_by TEXT,
    source TEXT NOT NULL DEFAULT 'correlation-engine',
    PRIMARY KEY (tenant_id, case_id, alert_id),
    FOREIGN KEY (tenant_id, observation_key)
        REFERENCES correlation_observations(tenant_id, observation_key)
        ON DELETE SET NULL (observation_key)
);

CREATE INDEX IF NOT EXISTS ix_case_dedup_witnesses_case
    ON case_dedup_witnesses (tenant_id, case_id);

CREATE INDEX IF NOT EXISTS ix_case_dedup_witnesses_alert
    ON case_dedup_witnesses (tenant_id, alert_id);

CREATE INDEX IF NOT EXISTS ix_case_dedup_witnesses_canonical
    ON case_dedup_witnesses (tenant_id, canonical_alert_id);

COMMENT ON TABLE case_dedup_witnesses IS
    'Soft-deduplicated loser alerts linked to a Case through their canonical winner. They are excluded from aisoc_cases.alert_ids; alerts.case_id may remain set as the witness ownership reference.';
COMMENT ON COLUMN case_dedup_witnesses.alert_id IS
    'Loser alert (funnel_stage=deduplicated / canonical_alert_id set) shown as a witness of the Case.';
COMMENT ON COLUMN case_dedup_witnesses.canonical_alert_id IS
    'Canonical winner alert that carries the Case membership.';
COMMENT ON COLUMN case_dedup_witnesses.observation_key IS
    'Optional correlation observation that covers this witness alert.';
COMMENT ON COLUMN case_dedup_witnesses.source IS
    'Writer that attached the witness (correlation-engine, backfill, repair, manual).';

-- Guard: a witness row needs a canonical winner, cannot point at itself, and
-- must stay inside one tenant. The funnel_stage check is deliberately omitted:
-- legacy rows may have canonical_alert_id without the stage label yet.
CREATE OR REPLACE FUNCTION enforce_case_dedup_witness_guard()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.canonical_alert_id IS NULL THEN
        RAISE EXCEPTION 'case_dedup_witnesses requires canonical_alert_id'
            USING ERRCODE = 'check_violation';
    END IF;

    IF NEW.alert_id = NEW.canonical_alert_id THEN
        RAISE EXCEPTION 'case_dedup_witnesses cannot link an alert as its own witness'
            USING ERRCODE = 'check_violation';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM aisoc_cases c
         WHERE c.id = NEW.case_id
           AND c.tenant_id = NEW.tenant_id
    ) THEN
        RAISE EXCEPTION 'case_dedup_witnesses case % is not in tenant %',
            NEW.case_id, NEW.tenant_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM alerts a
         WHERE a.id = NEW.alert_id
           AND a.tenant_id = NEW.tenant_id
    ) THEN
        RAISE EXCEPTION 'case_dedup_witnesses alert % is not in tenant %',
            NEW.alert_id, NEW.tenant_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM alerts a
         WHERE a.id = NEW.canonical_alert_id
           AND a.tenant_id = NEW.tenant_id
    ) THEN
        RAISE EXCEPTION 'case_dedup_witnesses canonical alert % is not in tenant %',
            NEW.canonical_alert_id, NEW.tenant_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_case_dedup_witness_guard ON case_dedup_witnesses;
CREATE TRIGGER trg_case_dedup_witness_guard
BEFORE INSERT OR UPDATE ON case_dedup_witnesses
FOR EACH ROW EXECUTE FUNCTION enforce_case_dedup_witness_guard();

ALTER TABLE case_dedup_witnesses ENABLE ROW LEVEL SECURITY;
ALTER TABLE case_dedup_witnesses FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON case_dedup_witnesses;
CREATE POLICY tenant_isolation ON case_dedup_witnesses
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

COMMIT;
