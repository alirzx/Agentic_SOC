BEGIN;

ALTER TABLE workspace_tkg_bindings
    ADD COLUMN derived_knowledge boolean NOT NULL DEFAULT false,
    ADD COLUMN derived_active_since timestamptz NOT NULL DEFAULT now();

CREATE FUNCTION tkg_derived_binding_epoch() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.enabled AND NEW.derived_knowledge AND NOT (OLD.enabled AND OLD.derived_knowledge) THEN
        NEW.derived_active_since := clock_timestamp();
    ELSE
        NEW.derived_active_since := OLD.derived_active_since;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER tkg_derived_binding_activation BEFORE UPDATE ON workspace_tkg_bindings
    FOR EACH ROW EXECUTE FUNCTION tkg_derived_binding_epoch();

-- Alert deliveries retain their existing table, receipts and credentials.
CREATE TABLE tkg_knowledge_deliveries (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL, binding_id uuid NOT NULL, kb_id uuid NOT NULL, source_id uuid NOT NULL,
    record_kind text NOT NULL CHECK (record_kind IN ('triage_decision','case_record')),
    record_id uuid NOT NULL, revision_id uuid NOT NULL,
    part_count integer NOT NULL DEFAULT 1 CHECK (part_count BETWEEN 1 AND 64),
    part integer NOT NULL DEFAULT 0 CHECK (part >= 0 AND part < part_count),
    observed_at timestamptz NOT NULL, fingerprint text,
    required_alert_ids uuid[] NOT NULL DEFAULT '{}',
    snapshot jsonb, payload bytea, payload_hash text,
    state text NOT NULL DEFAULT 'not_submitted' CHECK (state IN
        ('not_submitted','submitting','retry_scheduled','pending_materialization','bound','quarantined')),
    receipt_id uuid, receipt_status text, receipt_delivery_state text, receipt_accepted_at timestamptz,
    attempts int NOT NULL DEFAULT 0, error_code text,
    next_attempt timestamptz NOT NULL DEFAULT now(),
    reconcile_after timestamptz NOT NULL DEFAULT now(),
    reconcile_fence bigint NOT NULL DEFAULT 0, reconcile_failures int NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (state <> 'bound' OR receipt_id IS NOT NULL),
    CHECK (record_kind='case_record' OR part_count=1),
    UNIQUE (tenant_id,binding_id,record_kind,record_id,revision_id,part),
    FOREIGN KEY (tenant_id,binding_id,kb_id,source_id)
        REFERENCES workspace_tkg_bindings(tenant_id,id,kb_id,source_id)
);
CREATE INDEX tkg_derived_due ON tkg_knowledge_deliveries(next_attempt,id)
    WHERE state IN ('not_submitted','submitting','retry_scheduled');
CREATE INDEX tkg_derived_receipts ON tkg_knowledge_deliveries(reconcile_after,id)
    WHERE state='pending_materialization' AND receipt_id IS NOT NULL;
CREATE INDEX tkg_derived_alert_dependencies ON tkg_knowledge_deliveries USING gin(required_alert_ids);
CREATE INDEX tkg_derived_history
    ON tkg_knowledge_deliveries(tenant_id,binding_id,record_kind,record_id,observed_at DESC,part DESC);
CREATE INDEX tkg_case_legacy_alert_ids ON aisoc_cases USING gin(alert_ids);
ALTER TABLE tkg_knowledge_deliveries ENABLE ROW LEVEL SECURITY;
CREATE POLICY tkg_derived_workspace ON tkg_knowledge_deliveries
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
REVOKE ALL ON tkg_knowledge_deliveries FROM PUBLIC, aisoc_app;
GRANT SELECT (id,tenant_id,binding_id,record_kind,record_id,revision_id,part_count,part,observed_at,
              fingerprint,required_alert_ids,state,error_code,receipt_id)
    ON tkg_knowledge_deliveries TO aisoc_app;
GRANT INSERT (tenant_id,binding_id,kb_id,source_id,record_kind,record_id,revision_id,observed_at,
              required_alert_ids,snapshot,part,part_count,fingerprint,state,error_code)
    ON tkg_knowledge_deliveries TO aisoc_app;

CREATE FUNCTION tkg_derived_delivery_blockers(workspace uuid, target_delivery uuid)
RETURNS TABLE(reason text) LANGUAGE sql STABLE AS $$
    SELECT DISTINCT why.reason
    FROM tkg_knowledge_deliveries d JOIN workspace_tkg_bindings b
      ON (b.tenant_id,b.id)=(d.tenant_id,d.binding_id)
    CROSS JOIN LATERAL (
        SELECT CASE WHEN NOT b.enabled OR NOT b.derived_knowledge THEN 'binding_disabled' END AS reason
        UNION ALL SELECT 'source_unavailable' WHERE d.error_code IN
            ('http_401','http_403','http_404','binding_credential_unavailable','binding_credential_invalid',
             'instance_origin_invalid','receipt_binding_unavailable')
        UNION ALL SELECT CASE WHEN p.state='quarantined' THEN 'terminal_predecessor' ELSE 'pending_predecessor' END
            FROM tkg_knowledge_deliveries p WHERE (p.tenant_id,p.binding_id,p.record_kind,p.record_id)=
                (workspace,d.binding_id,d.record_kind,d.record_id) AND p.observed_at<d.observed_at
                AND p.state<>'bound' AND NOT (p.state='quarantined' AND p.receipt_id IS NULL
                    AND p.error_code IS NOT DISTINCT FROM 'case_member_limit_exceeded')
        UNION ALL SELECT CASE WHEN ad.state='bound' THEN NULL
            WHEN a.id IS NULL THEN 'unauthorized_or_removed_alert'
            WHEN ad.state='quarantined' THEN 'terminal_alert_dependency'
            WHEN ad.id IS NOT NULL THEN 'pending_alert_dependency'
            WHEN NOT b.auto_ingest THEN 'alert_binding_disabled'
            ELSE 'missing_alert_dependency' END
          FROM unnest(d.required_alert_ids) rid(id)
          LEFT JOIN alerts a ON a.id=rid.id AND a.tenant_id=workspace AND a.connector_id=b.connector_id
            AND a.connector_type='splunk'
          LEFT JOIN tkg_alert_deliveries ad ON ad.tenant_id=workspace AND ad.binding_id=d.binding_id AND ad.alert_row_id=rid.id
    ) why WHERE d.tenant_id=workspace AND d.id=target_delivery AND why.reason IS NOT NULL
$$;

-- Shared by coverage and Recon. A receipt for one part cannot qualify a Case.
CREATE FUNCTION tkg_case_delivery_coverage(workspace uuid, target_case uuid)
RETURNS TABLE(binding_id uuid, expected_parts int, present_parts int, bound_parts int, state text)
LANGUAGE sql STABLE AS $$
    WITH owned_case AS (
        SELECT c.id,c.alert_ids FROM aisoc_cases c WHERE c.id=target_case AND c.tenant_id=workspace
    ), latest AS (
        SELECT DISTINCT ON (d.binding_id) d.binding_id, d.observed_at
        FROM tkg_knowledge_deliveries d
        WHERE d.tenant_id=workspace AND d.record_id=target_case AND d.record_kind='case_record'
        ORDER BY d.binding_id,d.observed_at DESC
    ), parts AS (
        SELECT d.binding_id, l.observed_at, max(d.part_count) AS expected, count(*)::int AS present,
            count(*) FILTER (WHERE d.state='bound' AND d.receipt_id IS NOT NULL)::int AS bound,
            count(DISTINCT d.revision_id)=1 AND count(DISTINCT d.part_count)=1
                AND count(DISTINCT d.part)=count(*) AND count(*)=max(d.part_count) AS complete_set,
            bool_or(d.state='quarantined') AS quarantined,
            bool_or(d.error_code='case_member_limit_exceeded') AS oversized
        FROM latest l JOIN tkg_knowledge_deliveries d USING (binding_id,observed_at)
        WHERE d.tenant_id=workspace AND d.record_id=target_case AND d.record_kind='case_record'
        GROUP BY d.binding_id,l.observed_at
    ), binding_scope AS (
        SELECT p.binding_id FROM parts p
        UNION
        SELECT b.id FROM workspace_tkg_bindings b
        JOIN alerts a ON a.tenant_id=b.tenant_id AND a.connector_id=b.connector_id
        JOIN owned_case c ON a.case_id=c.id OR (a.case_id IS NULL AND a.id=ANY(c.alert_ids))
        WHERE b.tenant_id=workspace AND b.derived_knowledge AND b.source_system='splunk' AND a.connector_type='splunk'
    )
    SELECT scope.binding_id,p.expected,COALESCE(p.present,0),COALESCE(p.bound,0),
        CASE WHEN NOT b.enabled OR NOT b.derived_knowledge THEN 'binding_disabled'
             WHEN p.binding_id IS NULL THEN 'revision_not_captured'
             WHEN p.observed_at<b.derived_active_since THEN 'revision_before_activation'
             WHEN p.oversized THEN 'case_member_limit_exceeded'
             WHEN NOT p.complete_set THEN 'incomplete_parts'
             WHEN p.bound=p.expected THEN 'complete_bound_revision'
             WHEN p.quarantined THEN 'quarantined_revision'
             WHEN p.bound>0 THEN 'partially_bound_revision'
             ELSE 'pending_revision' END
    FROM binding_scope scope JOIN workspace_tkg_bindings b ON b.id=scope.binding_id AND b.tenant_id=workspace
    LEFT JOIN parts p USING (binding_id)
    WHERE EXISTS (SELECT 1 FROM owned_case)
$$;

CREATE FUNCTION tkg_repair_derived_alert(workspace uuid, delivery uuid, target_alert uuid)
RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
    IF workspace IS DISTINCT FROM NULLIF(current_setting('app.current_tenant_id', true),'')::uuid THEN
        RETURN false;
    END IF;
    PERFORM tkg_enqueue(a,b) FROM tkg_knowledge_deliveries d
    JOIN workspace_tkg_bindings b ON (b.tenant_id,b.id)=(d.tenant_id,d.binding_id)
    JOIN alerts a ON a.id=target_alert AND a.tenant_id=workspace AND a.connector_id=b.connector_id
    WHERE d.tenant_id=workspace AND d.id=delivery AND target_alert=ANY(d.required_alert_ids)
      AND d.state IN ('not_submitted','retry_scheduled','submitting')
      AND b.enabled AND b.auto_ingest AND b.derived_knowledge AND b.source_system='splunk' AND a.connector_type='splunk'
      AND NOT EXISTS (SELECT 1 FROM tkg_alert_deliveries prior
          WHERE prior.tenant_id=workspace AND prior.binding_id=b.id AND prior.alert_row_id=target_alert);
    RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION tkg_repair_derived_alert(uuid,uuid,uuid) FROM PUBLIC;

-- This is an allowlisted projection, with an additional conservative filter for
-- free text. Original evidence, prompts and response proposals stay in SOC.
CREATE FUNCTION tkg_derived_text(value text, max_chars integer) RETURNS text
LANGUAGE sql IMMUTABLE STRICT AS $$
    SELECT CASE WHEN value !~* '\m(password|passwd|credentials?|authorization|bearer|secrets?|api[_ -]?key|access[_ -]?token|private key)\M'
        AND value !~ '(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|(AKIA|ASIA)[A-Z0-9]{16}|(sk-|xox[baprs]-)[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.)'
        THEN nullif(left(btrim(regexp_replace(value, '[[:space:][:cntrl:]]+', ' ', 'g')),max_chars),'') END
$$;

CREATE FUNCTION tkg_capture_triage() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    previous_tenant text := current_setting('app.current_tenant_id', true);
    canonical_verdict text := coalesce(NEW.payload->>'canonical_verdict', NEW.payload->>'verdict', '');
    source_tier text := substring(NEW.agent from length('auto_triage:')+1);
BEGIN
    IF NEW.agent NOT LIKE 'auto_triage:%'
       OR canonical_verdict NOT IN
          ('true_positive','benign_true_positive','false_positive','needs_review','benign')
       OR jsonb_typeof(NEW.payload->'confidence') IS DISTINCT FROM 'number' THEN
        RETURN NEW;
    END IF;
    IF (NEW.payload->>'confidence')::numeric NOT BETWEEN 0 AND 1 THEN
        RETURN NEW;
    END IF;
    PERFORM set_config('app.current_tenant_id',NEW.tenant_id::text,true);
    IF NOT EXISTS (SELECT 1 FROM workspace_tkg_bindings b WHERE b.tenant_id=NEW.tenant_id
                           AND b.enabled AND b.derived_knowledge AND b.source_system='splunk') THEN
        PERFORM set_config('app.current_tenant_id',coalesce(previous_tenant,''),true);
        RETURN NEW;
    END IF;
    INSERT INTO tkg_knowledge_deliveries
        (tenant_id,binding_id,kb_id,source_id,record_kind,record_id,revision_id,observed_at,required_alert_ids,snapshot)
    SELECT NEW.tenant_id,b.id,b.kb_id,b.source_id,'triage_decision',NEW.id,NEW.id,NEW.ts,ARRAY[a.id],
        jsonb_strip_nulls(jsonb_build_object(
          'decision_id',NEW.id,'alert_row_id',a.id,'investigation_run_id',NEW.run_id,
          'agent_id',NEW.agent,'tier',tkg_derived_text(source_tier,128),
          'verdict',canonical_verdict,'confidence',NEW.payload->'confidence',
          'confidence_semantics','soc_reported_score_0_1','decided_at',NEW.ts,
          'model_version',CASE WHEN source_tier='llm' THEN tkg_derived_text(NEW.payload->>'model_version',128) END,
          'decision_source',CASE WHEN source_tier IN ('llm','deterministic','cached','memory','override') THEN source_tier END,
          'auto_closed',NEW.payload->'auto_closed','associated_case_id',c.id,'revision',1))
    FROM investigation_runs r
    JOIN alerts a ON a.tenant_id=r.tenant_id AND a.id=CASE
        WHEN r.case_id ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        THEN r.case_id::uuid END
    JOIN workspace_tkg_bindings b ON b.tenant_id=a.tenant_id AND b.connector_id=a.connector_id
    LEFT JOIN aisoc_cases c ON c.id=a.case_id AND c.tenant_id=a.tenant_id
    WHERE r.id=NEW.run_id AND r.tenant_id=NEW.tenant_id
      AND a.connector_type='splunk' AND b.source_system='splunk' AND b.enabled AND b.derived_knowledge
    ON CONFLICT DO NOTHING;
    PERFORM set_config('app.current_tenant_id',coalesce(previous_tenant,''),true);
    RETURN NEW;
END $$;
CREATE TRIGGER tkg_durable_triage AFTER INSERT ON investigation_events
    FOR EACH ROW WHEN (NEW.kind='triage_verdict') EXECUTE FUNCTION tkg_capture_triage();

CREATE FUNCTION tkg_capture_case(workspace uuid, target_case uuid) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
    case_row aisoc_cases;
    binding workspace_tkg_bindings;
    members uuid[];
    member_count integer;
    total_count integer;
    prior_parts integer;
    prior_digest text;
    prior_observed timestamptz;
    current_digest text;
    part_number integer;
    parts integer;
    revision uuid;
    revision_at timestamptz;
    attributes jsonb;
    part_members uuid[];
BEGIN
    IF workspace IS NULL OR target_case IS NULL OR
       workspace IS DISTINCT FROM NULLIF(current_setting('app.current_tenant_id', true),'')::uuid THEN RETURN; END IF;
    IF NOT EXISTS (SELECT 1 FROM workspace_tkg_bindings b WHERE b.tenant_id=workspace
                           AND b.enabled AND b.derived_knowledge AND b.source_system='splunk') THEN
        RETURN;
    END IF;
    -- A committed transfer can touch several Cases. Use one workspace capture
    -- lock so deferred callbacks cannot take per-Case locks in opposing orders.
    PERFORM pg_advisory_xact_lock(hashtext('tkg_case_capture'),hashtext(workspace::text));
    SELECT * INTO case_row FROM aisoc_cases c WHERE c.id=target_case AND c.tenant_id=workspace;
    IF FOUND THEN
        SELECT count(*) INTO total_count FROM alerts a WHERE a.tenant_id=workspace
            AND (a.case_id=target_case OR (a.case_id IS NULL AND a.id=ANY(case_row.alert_ids)));
        attributes := jsonb_strip_nulls(jsonb_build_object(
           'case_id',target_case,'case_number',tkg_derived_text(case_row.case_number,128),
           'title',tkg_derived_text(case_row.title,256),
           'severity',case_row.severity,'status',case_row.status,'creation_method',case_row.creation_method,
           'created_at',case_row.created_at,'alert_count',total_count));
        FOR binding IN SELECT b.* FROM workspace_tkg_bindings b WHERE b.tenant_id=workspace
                       AND b.enabled AND b.derived_knowledge AND b.source_system='splunk' ORDER BY b.id
        LOOP
            SELECT count(*) INTO member_count FROM alerts a WHERE a.tenant_id=workspace
                AND a.connector_id=binding.connector_id AND a.connector_type='splunk'
                AND (a.case_id=target_case OR (a.case_id IS NULL AND a.id=ANY(case_row.alert_ids)));
            SELECT d.fingerprint,d.part+1,d.observed_at INTO prior_digest,prior_parts,prior_observed FROM tkg_knowledge_deliveries d
                WHERE d.tenant_id=workspace AND d.binding_id=binding.id
                  AND d.record_kind='case_record' AND d.record_id=target_case
                ORDER BY d.observed_at DESC,d.part DESC LIMIT 1;
            IF member_count=0 AND prior_parts IS NULL THEN CONTINUE; END IF;
            revision := gen_random_uuid();
            revision_at := greatest(clock_timestamp(), prior_observed + interval '1 microsecond');
            IF member_count > 4096 THEN
                IF prior_digest IS DISTINCT FROM 'case_member_limit_exceeded' OR prior_observed<binding.derived_active_since THEN
                    INSERT INTO tkg_knowledge_deliveries
                      (tenant_id,binding_id,kb_id,source_id,record_kind,record_id,revision_id,observed_at,
                       fingerprint,state,error_code,snapshot)
                    VALUES (workspace,binding.id,binding.kb_id,binding.source_id,'case_record',target_case,revision,
                        revision_at,'case_member_limit_exceeded','quarantined','case_member_limit_exceeded',
                        jsonb_build_object('binding_alert_count',member_count));
                END IF;
                CONTINUE;
            END IF;
            SELECT coalesce(array_agg(a.id ORDER BY a.id),'{}') INTO members FROM alerts a WHERE a.tenant_id=workspace
                AND a.connector_id=binding.connector_id AND a.connector_type='splunk'
                AND (a.case_id=target_case OR (a.case_id IS NULL AND a.id=ANY(case_row.alert_ids)));
            member_count := cardinality(members);
            SELECT greatest(1,(member_count+63)/64,coalesce(max(d.part)+1,1)) INTO parts
                FROM tkg_knowledge_deliveries d WHERE d.tenant_id=workspace AND d.binding_id=binding.id
                  AND d.record_kind='case_record' AND d.record_id=target_case;
            current_digest := md5(attributes::text || members::text);
            IF current_digest IS NOT DISTINCT FROM prior_digest AND prior_observed>=binding.derived_active_since THEN CONTINUE; END IF;
            FOR part_number IN 0..parts-1 LOOP
                part_members := members[part_number*64+1:(part_number+1)*64];
                INSERT INTO tkg_knowledge_deliveries
                  (tenant_id,binding_id,kb_id,source_id,record_kind,record_id,revision_id,part,part_count,observed_at,
                   fingerprint,required_alert_ids,snapshot)
                VALUES (workspace,binding.id,binding.kb_id,binding.source_id,'case_record',target_case,revision,
                        part_number,parts,revision_at,current_digest,part_members,attributes || jsonb_build_object(
                          'revision_id',revision,'observed_at',revision_at,'part',part_number,'part_count',parts,
                          'binding_alert_count',member_count,'member_alert_ids',part_members));
            END LOOP;
        END LOOP;
    END IF;
END $$;

CREATE FUNCTION tkg_after_case_write() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE previous_tenant text := current_setting('app.current_tenant_id', true);
BEGIN
    IF NEW.tenant_id IS NULL THEN RETURN NEW; END IF;
    PERFORM set_config('app.current_tenant_id',NEW.tenant_id::text,true);
    PERFORM tkg_capture_case(NEW.tenant_id,NEW.id);
    PERFORM set_config('app.current_tenant_id',coalesce(previous_tenant,''),true);
    RETURN NEW;
END $$;
-- Read final linked membership after all writes in the source transaction.
CREATE CONSTRAINT TRIGGER tkg_committed_case AFTER INSERT OR UPDATE OF alert_ids,case_number,title,severity,status,creation_method
    ON aisoc_cases DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION tkg_after_case_write();

CREATE FUNCTION tkg_after_case_membership() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE old_case uuid; new_case uuid; target uuid; workspace uuid;
        previous_tenant text := current_setting('app.current_tenant_id', true);
        legacy_alert uuid;
BEGIN
    IF TG_OP <> 'INSERT' THEN old_case := OLD.case_id; END IF;
    IF TG_OP <> 'DELETE' THEN new_case := NEW.case_id; END IF;
    IF TG_OP='UPDATE' AND old_case IS NOT DISTINCT FROM new_case THEN RETURN NULL; END IF;
    workspace := CASE WHEN TG_OP='DELETE' THEN OLD.tenant_id ELSE NEW.tenant_id END;
    IF TG_OP<>'INSERT' AND old_case IS NULL THEN legacy_alert := OLD.id; END IF;
    IF old_case IS NULL AND new_case IS NULL AND legacy_alert IS NULL THEN RETURN NULL; END IF;
    PERFORM set_config('app.current_tenant_id',workspace::text,true);
    IF NOT EXISTS (SELECT 1 FROM workspace_tkg_bindings b WHERE b.tenant_id=workspace
                           AND b.enabled AND b.derived_knowledge AND b.source_system='splunk') THEN
        PERFORM set_config('app.current_tenant_id',coalesce(previous_tenant,''),true);
        RETURN NULL;
    END IF;
    FOR target IN
        SELECT id FROM unnest(ARRAY[old_case,new_case]) id WHERE id IS NOT NULL
        UNION SELECT c.id FROM aisoc_cases c
            WHERE legacy_alert IS NOT NULL AND c.tenant_id=workspace AND c.alert_ids @> ARRAY[legacy_alert]
        ORDER BY id
    LOOP
        PERFORM tkg_capture_case(workspace,target);
    END LOOP;
    PERFORM set_config('app.current_tenant_id',coalesce(previous_tenant,''),true);
    RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER tkg_committed_alert_membership AFTER INSERT OR UPDATE OF case_id OR DELETE
    ON alerts DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION tkg_after_case_membership();

COMMIT;
