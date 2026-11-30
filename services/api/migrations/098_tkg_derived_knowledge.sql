BEGIN;

ALTER TABLE workspace_tkg_bindings
    ADD COLUMN derived_knowledge boolean NOT NULL DEFAULT false;

-- Alert deliveries retain their existing table, receipts and credentials.
CREATE TABLE tkg_knowledge_deliveries (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL, binding_id uuid NOT NULL, kb_id uuid NOT NULL, source_id uuid NOT NULL,
    record_kind text NOT NULL CHECK (record_kind IN ('triage_decision','case_record')),
    record_id uuid NOT NULL, revision_id uuid NOT NULL, part integer NOT NULL DEFAULT 0 CHECK (part BETWEEN 0 AND 63),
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
ALTER TABLE tkg_knowledge_deliveries ENABLE ROW LEVEL SECURITY;
CREATE POLICY tkg_derived_workspace ON tkg_knowledge_deliveries
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
REVOKE ALL ON tkg_knowledge_deliveries FROM PUBLIC, aisoc_app;
GRANT SELECT, INSERT ON tkg_knowledge_deliveries TO aisoc_app;

-- This is an allowlisted projection, with an additional conservative filter for
-- free text. Original evidence, prompts and response proposals stay in SOC.
CREATE FUNCTION tkg_derived_text(value text, max_chars integer) RETURNS text
LANGUAGE sql IMMUTABLE STRICT AS $$
    SELECT CASE WHEN value !~* '\m(password|passwd|credentials?|authorization|bearer|secrets?|api[_ -]?key|access[_ -]?token|private key)\M'
        THEN nullif(left(btrim(regexp_replace(value, '[[:space:][:cntrl:]]+', ' ', 'g')),max_chars),'') END
$$;

CREATE FUNCTION tkg_capture_triage() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    previous_tenant text := current_setting('app.current_tenant_id', true);
    canonical_verdict text := coalesce(NEW.payload->>'canonical_verdict', NEW.payload->>'verdict', '');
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
    INSERT INTO tkg_knowledge_deliveries
        (tenant_id,binding_id,kb_id,source_id,record_kind,record_id,revision_id,observed_at,required_alert_ids,snapshot)
    SELECT NEW.tenant_id,b.id,b.kb_id,b.source_id,'triage_decision',NEW.id,NEW.id,NEW.ts,ARRAY[a.id],
        jsonb_strip_nulls(jsonb_build_object(
          'decision_id',NEW.id,'alert_row_id',a.id,'investigation_run_id',NEW.run_id,
          'agent_id',NEW.agent,'tier',substring(NEW.agent from length('auto_triage:')+1),
          'verdict',canonical_verdict,'confidence',NEW.payload->'confidence',
          'confidence_semantics','soc_reported_score_0_1','decided_at',NEW.ts,
          'model_version',tkg_derived_text(NEW.payload->>'model_version',128),
          'decision_source',tkg_derived_text(NEW.payload->>'decision_source',128),
          'rationale',tkg_derived_text(NEW.payload->>'rationale',1000),
          'findings', (SELECT jsonb_agg(clean ORDER BY position) FROM (
              SELECT tkg_derived_text(item #>> '{}',320) AS clean, position
              FROM jsonb_array_elements(CASE WHEN jsonb_typeof(NEW.payload->'findings')='array'
                  THEN NEW.payload->'findings' ELSE '[]'::jsonb END) WITH ORDINALITY AS source(item,position)
              WHERE position <= 8 AND jsonb_typeof(item)='string'
            ) bounded WHERE clean IS NOT NULL),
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
    previous_tenant text := current_setting('app.current_tenant_id', true);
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
    IF workspace IS NULL OR target_case IS NULL THEN RETURN; END IF;
    PERFORM set_config('app.current_tenant_id',workspace::text,true);
    IF NOT EXISTS (SELECT 1 FROM workspace_tkg_bindings b WHERE b.tenant_id=workspace
                           AND b.enabled AND b.derived_knowledge AND b.source_system='splunk') THEN
        PERFORM set_config('app.current_tenant_id',coalesce(previous_tenant,''),true);
        RETURN;
    END IF;
    -- Serialize snapshots for concurrent successful claims of a Case.
    PERFORM pg_advisory_xact_lock(hashtext(workspace::text),hashtext(target_case::text));
    SELECT * INTO case_row FROM aisoc_cases c WHERE c.id=target_case AND c.tenant_id=workspace;
    IF FOUND THEN
        SELECT count(*) INTO total_count FROM alerts a WHERE a.tenant_id=workspace
            AND (a.case_id=target_case OR (a.case_id IS NULL AND a.id=ANY(case_row.alert_ids)));
        attributes := jsonb_strip_nulls(jsonb_build_object(
           'case_id',target_case,'case_number',tkg_derived_text(case_row.case_number,128),
           'title',tkg_derived_text(case_row.title,256),'summary',tkg_derived_text(case_row.description,1000),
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
                IF prior_digest IS DISTINCT FROM 'case_member_limit_exceeded' THEN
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
            IF current_digest IS NOT DISTINCT FROM prior_digest THEN CONTINUE; END IF;
            FOR part_number IN 0..parts-1 LOOP
                part_members := members[part_number*64+1:(part_number+1)*64];
                INSERT INTO tkg_knowledge_deliveries
                  (tenant_id,binding_id,kb_id,source_id,record_kind,record_id,revision_id,part,observed_at,
                   fingerprint,required_alert_ids,snapshot)
                VALUES (workspace,binding.id,binding.kb_id,binding.source_id,'case_record',target_case,revision,
                        part_number,revision_at,current_digest,part_members,attributes || jsonb_build_object(
                          'revision_id',revision,'observed_at',revision_at,'part',part_number,'part_count',parts,
                          'binding_alert_count',member_count,'member_alert_ids',part_members));
            END LOOP;
        END LOOP;
    END IF;
    PERFORM set_config('app.current_tenant_id',coalesce(previous_tenant,''),true);
END $$;

CREATE FUNCTION tkg_after_case_write() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM tkg_capture_case(NEW.tenant_id,NEW.id);
    RETURN NEW;
END $$;
-- Read final linked membership after all writes in the source transaction.
CREATE CONSTRAINT TRIGGER tkg_committed_case AFTER INSERT OR UPDATE OF alert_ids,title,description,severity,status,creation_method
    ON aisoc_cases DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION tkg_after_case_write();

CREATE FUNCTION tkg_after_case_membership() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE old_case uuid; new_case uuid; target uuid; workspace uuid;
BEGIN
    IF TG_OP <> 'INSERT' THEN old_case := OLD.case_id; END IF;
    IF TG_OP <> 'DELETE' THEN new_case := NEW.case_id; END IF;
    IF TG_OP='UPDATE' AND old_case IS NOT DISTINCT FROM new_case THEN RETURN NULL; END IF;
    workspace := CASE WHEN TG_OP='DELETE' THEN OLD.tenant_id ELSE NEW.tenant_id END;
    FOR target IN
        SELECT id FROM unnest(ARRAY[old_case,new_case]) id WHERE id IS NOT NULL ORDER BY id
    LOOP
        PERFORM tkg_capture_case(workspace,target);
    END LOOP;
    RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER tkg_committed_alert_membership AFTER INSERT OR UPDATE OF case_id OR DELETE
    ON alerts DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION tkg_after_case_membership();

COMMIT;
