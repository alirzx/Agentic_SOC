BEGIN;

ALTER TABLE workspace_tkg_bindings
    ADD COLUMN IF NOT EXISTS delivery_scope TEXT NOT NULL DEFAULT 'canonical'
    CHECK (delivery_scope IN ('canonical', 'all'));

COMMENT ON COLUMN workspace_tkg_bindings.delivery_scope IS
    'Default automatic TKG delivery scope. Correlation-eligible canonical alerts wait for settlement; alerts excluded from correlation enqueue immediately. all explicitly includes witness rows.';

CREATE OR REPLACE FUNCTION tkg_enqueue_scoped(
    a alerts,
    b workspace_tkg_bindings,
    requested_scope text,
    producer_version integer
) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
    IF requested_scope IS NULL OR requested_scope NOT IN ('canonical', 'all') THEN
        RAISE EXCEPTION 'invalid TKG delivery scope: %', requested_scope;
    END IF;
    INSERT INTO tkg_alert_deliveries
      (tenant_id, alert_row_id, binding_id, kb_id, source_id, snapshot)
    SELECT a.tenant_id, a.id, b.id, b.kb_id, b.source_id, jsonb_build_object(
      'id', a.id,
      'title', a.title,
      'connector_id', a.connector_id,
      'connector_type', a.connector_type,
      'case_id', a.case_id,
      'canonical_alert_id', a.canonical_alert_id,
      'occurrence_count', a.occurrence_count,
      'funnel_stage', a.funnel_stage,
      'correlation_state', a.correlation_state,
      'normalizer_version', a.normalizer_version,
      'llm_payload', a.llm_payload,
      'source_event_ids', a.source_event_ids,
      'raw_event', a.raw_event,
      'rule_id', a.rule_id,
      'rule_name', a.rule_name,
      'ocsf_class_uid', a.ocsf_class_uid,
      'affected_hosts', a.affected_hosts,
      'affected_users', a.affected_users,
      'affected_ips', a.affected_ips,
      'correlation_observation_ids', COALESCE((
          SELECT jsonb_agg(DISTINCT observation.observation_key ORDER BY observation.observation_key)
          FROM correlation_observations observation
          WHERE observation.tenant_id = a.tenant_id
            AND a.id = ANY(observation.alert_ids)
            ), '[]'::jsonb)
        ) || CASE
                WHEN producer_version IN (2, 3)
                        THEN jsonb_build_object('producer_projection_version', producer_version)
                ELSE '{}'::jsonb
        END
    WHERE b.enabled
      AND a.tenant_id = b.tenant_id
      AND a.connector_id = b.connector_id
      AND (
          requested_scope = 'all'
          OR (
              a.canonical_alert_id IS NULL
              AND a.funnel_stage IS DISTINCT FROM 'deduplicated'
          )
      )
    ON CONFLICT (binding_id, alert_row_id) DO NOTHING;
END
$$;

CREATE OR REPLACE FUNCTION tkg_enqueue_scoped(
    a alerts,
    b workspace_tkg_bindings,
    requested_scope text
) RETURNS void
LANGUAGE sql AS $$
    SELECT tkg_enqueue_scoped(a, b, requested_scope, 3)
$$;

CREATE OR REPLACE FUNCTION tkg_enqueue(
    a alerts,
    b workspace_tkg_bindings,
    producer_version integer
) RETURNS void
LANGUAGE sql AS $$
    SELECT tkg_enqueue_scoped(a, b, b.delivery_scope, producer_version)
$$;

CREATE OR REPLACE FUNCTION tkg_enqueue(a alerts, b workspace_tkg_bindings) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM tkg_enqueue(a, b, 3);
END
$$;

CREATE OR REPLACE FUNCTION tkg_after_alert_insert() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE previous_tenant text := current_setting('app.current_tenant_id', true);
BEGIN
    PERFORM set_config('app.current_tenant_id', NEW.tenant_id::text, true);
    PERFORM tkg_enqueue(NEW, b, 3) FROM workspace_tkg_bindings b
     WHERE b.enabled AND b.auto_ingest
             AND b.tenant_id = NEW.tenant_id AND b.connector_id = NEW.connector_id
       AND (
           b.delivery_scope = 'all'
           OR (
               b.delivery_scope = 'canonical'
               AND NEW.canonical_alert_id IS NULL
               AND NEW.funnel_stage IS DISTINCT FROM 'deduplicated'
               AND (
                   (
                       NEW.correlation_state IS NOT NULL
                       AND NEW.correlation_state NOT IN ('claimed', 'deferred', 'error')
                   )
                   OR (
                       NEW.correlation_state IS NULL
                       AND (
                           NEW.llm_payload IS NULL
                           OR COALESCE(NEW.disposition, '') IN
                              ('false_positive', 'benign', 'benign_true_positive')
                       )
                   )
               )
           )
       );
    PERFORM set_config('app.current_tenant_id', COALESCE(previous_tenant, ''), true);
    RETURN NEW;
END
$$;

CREATE OR REPLACE FUNCTION tkg_after_alert_settlement() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE previous_tenant text := current_setting('app.current_tenant_id', true);
BEGIN
    IF NEW.canonical_alert_id IS NOT NULL
       OR NEW.funnel_stage = 'deduplicated'
       OR NEW.correlation_state IS NULL
       OR NEW.correlation_state IN ('claimed', 'deferred', 'error') THEN
        RETURN NEW;
    END IF;
    PERFORM set_config('app.current_tenant_id', NEW.tenant_id::text, true);
    PERFORM tkg_enqueue(NEW, b, 3) FROM workspace_tkg_bindings b
     WHERE b.enabled AND b.auto_ingest AND b.delivery_scope = 'canonical'
       AND b.tenant_id = NEW.tenant_id AND b.connector_id = NEW.connector_id;
    PERFORM set_config('app.current_tenant_id', COALESCE(previous_tenant, ''), true);
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS tkg_canonical_alert_settlement ON alerts;
CREATE TRIGGER tkg_canonical_alert_settlement AFTER UPDATE OF case_id, canonical_alert_id, funnel_stage, correlation_state
    ON alerts FOR EACH ROW EXECUTE FUNCTION tkg_after_alert_settlement();

COMMIT;
