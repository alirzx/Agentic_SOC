BEGIN;

CREATE TABLE IF NOT EXISTS case_observation_members (
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    case_id UUID NOT NULL REFERENCES aisoc_cases(id) ON DELETE CASCADE,
    observation_key TEXT NOT NULL,
    alert_id UUID NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, case_id, observation_key, alert_id),
    FOREIGN KEY (tenant_id, observation_key)
        REFERENCES correlation_observations(tenant_id, observation_key)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_case_observation_members_case
    ON case_observation_members (tenant_id, case_id, observation_key);

CREATE INDEX IF NOT EXISTS ix_case_observation_members_observation
    ON case_observation_members (tenant_id, observation_key, case_id);

CREATE TABLE IF NOT EXISTS case_entity_rebuild_queue (
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    case_id UUID NOT NULL REFERENCES aisoc_cases(id) ON DELETE CASCADE,
    reason TEXT NOT NULL,
    queued_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, case_id)
);

CREATE TABLE IF NOT EXISTS case_entities (
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    case_id UUID NOT NULL REFERENCES aisoc_cases(id) ON DELETE CASCADE,
    entity_type TEXT NOT NULL,
    normalized_value TEXT NOT NULL,
    display_value TEXT NOT NULL,
    alert_count INTEGER NOT NULL DEFAULT 0,
    observation_count INTEGER NOT NULL DEFAULT 0,
    first_seen TIMESTAMPTZ,
    last_seen TIMESTAMPTZ,
    source TEXT NOT NULL DEFAULT 'correlation_observations',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, case_id, entity_type, normalized_value),
    CONSTRAINT ck_case_entities_type CHECK (entity_type IN (
        'host','user','ip','domain','hash','process_guid','process','url','file',
        'registry_key','command','user_agent','signature','email_address',
        'email_subject','service','registry_value','cloud_resource','certificate'
    ))
);

CREATE TABLE IF NOT EXISTS case_entity_alerts (
    tenant_id UUID NOT NULL,
    case_id UUID NOT NULL,
    entity_type TEXT NOT NULL,
    normalized_value TEXT NOT NULL,
    alert_id UUID NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, case_id, entity_type, normalized_value, alert_id),
    FOREIGN KEY (tenant_id, case_id, entity_type, normalized_value)
        REFERENCES case_entities(tenant_id, case_id, entity_type, normalized_value)
        ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS case_entity_observations (
    tenant_id UUID NOT NULL,
    case_id UUID NOT NULL,
    entity_type TEXT NOT NULL,
    normalized_value TEXT NOT NULL,
    observation_key TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, case_id, entity_type, normalized_value, observation_key),
    FOREIGN KEY (tenant_id, case_id, entity_type, normalized_value)
        REFERENCES case_entities(tenant_id, case_id, entity_type, normalized_value)
        ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, observation_key)
        REFERENCES correlation_observations(tenant_id, observation_key)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_case_entities_search
    ON case_entities (tenant_id, entity_type, normalized_value, case_id);

CREATE INDEX IF NOT EXISTS ix_case_entities_case
    ON case_entities (tenant_id, case_id, entity_type, alert_count DESC);

CREATE INDEX IF NOT EXISTS ix_case_entity_alerts_alert
    ON case_entity_alerts (tenant_id, alert_id, case_id);

CREATE INDEX IF NOT EXISTS ix_case_entity_observations_observation
    ON case_entity_observations (tenant_id, observation_key, case_id);

CREATE OR REPLACE FUNCTION refresh_case_observation_members_for_alert()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') AND OLD.case_id IS NOT NULL THEN
        DELETE FROM case_observation_members
         WHERE tenant_id = OLD.tenant_id
           AND case_id = OLD.case_id
           AND alert_id = OLD.id;

        INSERT INTO case_entity_rebuild_queue (tenant_id, case_id, reason)
        SELECT DISTINCT OLD.tenant_id, OLD.case_id, 'alert_membership_changed'
        FROM aisoc_cases c
        WHERE c.tenant_id = OLD.tenant_id
          AND c.id = OLD.case_id
        ON CONFLICT (tenant_id, case_id) DO UPDATE
          SET reason = EXCLUDED.reason, queued_at = now();
    END IF;

    IF TG_OP <> 'DELETE'
       AND NEW.case_id IS NOT NULL
       AND NEW.canonical_alert_id IS NULL
       AND NEW.funnel_stage IS DISTINCT FROM 'deduplicated' THEN
        INSERT INTO case_observation_members
            (tenant_id, case_id, observation_key, alert_id, updated_at)
        SELECT NEW.tenant_id, NEW.case_id, o.observation_key, NEW.id, now()
          FROM correlation_observations o
          JOIN aisoc_cases c
            ON c.tenant_id = NEW.tenant_id
           AND c.id = NEW.case_id
         WHERE o.tenant_id = NEW.tenant_id
           AND NEW.id = ANY(o.alert_ids)
        ON CONFLICT DO NOTHING;

        INSERT INTO case_entity_rebuild_queue (tenant_id, case_id, reason)
        SELECT DISTINCT NEW.tenant_id, NEW.case_id, 'alert_membership_changed'
        FROM aisoc_cases c
        WHERE c.tenant_id = NEW.tenant_id
          AND c.id = NEW.case_id
        ON CONFLICT (tenant_id, case_id) DO UPDATE
          SET reason = EXCLUDED.reason, queued_at = now();
    END IF;

    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_case_observation_members_alert ON alerts;
CREATE TRIGGER trg_case_observation_members_alert
AFTER INSERT OR DELETE OR UPDATE OF case_id, canonical_alert_id, funnel_stage ON alerts
FOR EACH ROW EXECUTE FUNCTION refresh_case_observation_members_for_alert();

CREATE OR REPLACE FUNCTION refresh_case_observation_members()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        INSERT INTO case_entity_rebuild_queue (tenant_id, case_id, reason)
        SELECT DISTINCT m.tenant_id, m.case_id, 'observation_changed'
          FROM case_observation_members m
         WHERE m.tenant_id = OLD.tenant_id
           AND m.observation_key = OLD.observation_key
        ON CONFLICT (tenant_id, case_id) DO UPDATE
          SET reason = EXCLUDED.reason, queued_at = now();

        DELETE FROM case_observation_members
         WHERE tenant_id = OLD.tenant_id
           AND observation_key = OLD.observation_key;
    END IF;

    IF TG_OP <> 'DELETE' THEN
        INSERT INTO case_observation_members
            (tenant_id, case_id, observation_key, alert_id, updated_at)
        SELECT DISTINCT NEW.tenant_id, a.case_id, NEW.observation_key, a.id, now()
          FROM alerts a
          JOIN aisoc_cases c
            ON c.tenant_id = a.tenant_id
           AND c.id = a.case_id
         WHERE a.tenant_id = NEW.tenant_id
           AND a.id = ANY(NEW.alert_ids)
           AND a.case_id IS NOT NULL
           AND a.canonical_alert_id IS NULL
           AND a.funnel_stage IS DISTINCT FROM 'deduplicated'
        ON CONFLICT DO NOTHING;

        INSERT INTO case_entity_rebuild_queue (tenant_id, case_id, reason)
        SELECT DISTINCT NEW.tenant_id, a.case_id, 'observation_changed'
          FROM alerts a
          JOIN aisoc_cases c
            ON c.tenant_id = a.tenant_id
           AND c.id = a.case_id
         WHERE a.tenant_id = NEW.tenant_id
           AND a.id = ANY(NEW.alert_ids)
           AND a.case_id IS NOT NULL
           AND a.canonical_alert_id IS NULL
           AND a.funnel_stage IS DISTINCT FROM 'deduplicated'
        ON CONFLICT (tenant_id, case_id) DO UPDATE
          SET reason = EXCLUDED.reason, queued_at = now();
    END IF;

    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_case_observation_members_observation ON correlation_observations;
CREATE TRIGGER trg_case_observation_members_observation
AFTER INSERT OR DELETE OR UPDATE OF alert_ids ON correlation_observations
FOR EACH ROW EXECUTE FUNCTION refresh_case_observation_members();

UPDATE correlation_observations o
   SET search_windows = COALESCE((
       SELECT jsonb_agg(
           window_value || jsonb_build_object(
               'alert_ids',
               COALESCE((
                   SELECT jsonb_agg(a.id::text ORDER BY a.id::text)
                     FROM unnest(o.alert_ids) AS alert_member(alert_id)
                     JOIN alerts a
                       ON a.tenant_id = o.tenant_id
                      AND a.id = alert_member.alert_id
                    WHERE a.llm_payload IS NOT NULL
                      AND jsonb_typeof(a.llm_payload) = 'object'
                      AND a.llm_payload->'time_window'->>'earliest'
                          IS NOT DISTINCT FROM window_value->>'earliest'
                      AND a.llm_payload->'time_window'->>'latest'
                          IS NOT DISTINCT FROM window_value->>'latest'
                      AND a.llm_payload->'time_window'->>'search_time'
                          IS NOT DISTINCT FROM window_value->>'search_time'
                      AND a.llm_payload->'time_window'->>'source'
                          IS NOT DISTINCT FROM window_value->>'source'
               ), '[]'::jsonb)
           )
           ORDER BY window_value->>'earliest', window_value->>'latest'
       )
         FROM jsonb_array_elements(COALESCE(o.search_windows, '[]'::jsonb)) window_value
   ), '[]'::jsonb)
 WHERE jsonb_typeof(o.search_windows) = 'array'
   AND EXISTS (
       SELECT 1 FROM jsonb_array_elements(o.search_windows) window_value
        WHERE NOT (window_value ? 'alert_ids')
   );

INSERT INTO case_observation_members
    (tenant_id, case_id, observation_key, alert_id, updated_at)
SELECT o.tenant_id, a.case_id, o.observation_key, a.id, now()
  FROM correlation_observations o
  JOIN alerts a
    ON a.tenant_id = o.tenant_id
   AND a.id = ANY(o.alert_ids)
 WHERE a.case_id IS NOT NULL
   AND a.canonical_alert_id IS NULL
   AND a.funnel_stage IS DISTINCT FROM 'deduplicated'
ON CONFLICT DO NOTHING;

INSERT INTO case_entity_rebuild_queue (tenant_id, case_id, reason)
SELECT c.tenant_id, c.id, 'migration_backfill'
  FROM aisoc_cases c
ON CONFLICT DO NOTHING;

ALTER TABLE case_observation_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE case_observation_members FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON case_observation_members;
CREATE POLICY tenant_isolation ON case_observation_members
  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE case_entity_rebuild_queue ENABLE ROW LEVEL SECURITY;
ALTER TABLE case_entity_rebuild_queue FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON case_entity_rebuild_queue;
CREATE POLICY tenant_isolation ON case_entity_rebuild_queue
  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE case_entities ENABLE ROW LEVEL SECURITY;
ALTER TABLE case_entities FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON case_entities;
CREATE POLICY tenant_isolation ON case_entities
  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE case_entity_alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE case_entity_alerts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON case_entity_alerts;
CREATE POLICY tenant_isolation ON case_entity_alerts
  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE case_entity_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE case_entity_observations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON case_entity_observations;
CREATE POLICY tenant_isolation ON case_entity_observations
  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

COMMENT ON TABLE case_observation_members IS
    'Case-scoped membership projection over global correlation observations.';
COMMENT ON TABLE case_entity_rebuild_queue IS
    'Dirty queue for transactional out-of-band Case entity projection rebuilds.';
COMMENT ON TABLE case_entities IS
    'Derived, searchable entity projection for cases. alerts.case_id remains ownership authority.';
COMMENT ON TABLE case_entity_alerts IS
    'Provenance bridge from a case entity to canonical/owned alert rows.';
COMMENT ON TABLE case_entity_observations IS
    'Provenance bridge from a case entity to correlation observation rows.';

COMMIT;
