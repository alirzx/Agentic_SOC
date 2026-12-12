BEGIN;
CREATE TABLE investigation_intents (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(), -- public poll ID and eventual ledger ID
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    subject_kind text NOT NULL CHECK(subject_kind IN ('alert','case')),
    subject_id uuid NOT NULL,
    trigger_kind text NOT NULL CHECK(trigger_kind IN ('manual','automatic','reassessment')),
    revision uuid NOT NULL,
    parent_id uuid UNIQUE,
    actor_id uuid,
    authority_digest text NOT NULL,
    binding_ids uuid[] NOT NULL,
    severity text NOT NULL,
    execution text NOT NULL DEFAULT 'requested' CHECK(execution IN
        ('requested','checking','waiting','running','retry_pending','completed','failed','cancelled')),
    knowledge text NOT NULL DEFAULT 'pending' CHECK(knowledge IN
        ('pending','ready','not_required','partial','ambiguous','unrouted','superseded','unavailable','unauthorized','quarantined')),
    context_digest text,
    observed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    knowledge_deadline timestamptz NOT NULL,
    queue_deadline timestamptz NOT NULL,
    execution_deadline timestamptz,
    next_attempt timestamptz NOT NULL DEFAULT now(),
    dispatched_at timestamptz,
    finished_at timestamptz,
    lease_until timestamptz,
    owner uuid,
    generation bigint NOT NULL DEFAULT 0,
    wake bigint NOT NULL DEFAULT 0,
    attempts integer NOT NULL DEFAULT 0,
    checks integer NOT NULL DEFAULT 0,
    reason varchar(64),
    CHECK ((execution IN ('checking','running')) = (owner IS NOT NULL)),
    CHECK ((owner IS NULL) = (lease_until IS NULL)),
    CHECK ((trigger_kind='reassessment') = (parent_id IS NOT NULL)),
    UNIQUE(tenant_id,id),
    FOREIGN KEY(tenant_id,parent_id) REFERENCES investigation_intents(tenant_id,id),
    UNIQUE(tenant_id,subject_kind,subject_id,trigger_kind,revision,authority_digest)
);
CREATE UNIQUE INDEX investigation_auto_event ON investigation_intents(tenant_id,revision)
    WHERE trigger_kind='automatic';
CREATE INDEX investigation_due ON investigation_intents(next_attempt,tenant_id,id)
    WHERE execution IN ('requested','waiting','retry_pending','checking','running');
CREATE INDEX investigation_active ON investigation_intents(tenant_id,lease_until)
    WHERE execution IN ('checking','running');
CREATE INDEX investigation_subject ON investigation_intents(tenant_id,subject_id)
    WHERE execution IN ('waiting','checking','running','completed');
CREATE TABLE investigation_transitions (
    tenant_id uuid NOT NULL, intent_id uuid NOT NULL, generation bigint NOT NULL,
    execution text NOT NULL, knowledge text NOT NULL, reason varchar(64),
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY(tenant_id,intent_id) REFERENCES investigation_intents(tenant_id,id)
);
CREATE INDEX investigation_history ON investigation_transitions(tenant_id,intent_id,observed_at);
ALTER TABLE investigation_intents ENABLE ROW LEVEL SECURITY;
ALTER TABLE investigation_transitions ENABLE ROW LEVEL SECURITY;
CREATE POLICY investigation_scope ON investigation_intents USING
    (tenant_id=nullif(current_setting('app.current_tenant_id',true),'')::uuid);
CREATE POLICY transition_scope ON investigation_transitions USING
    (tenant_id=nullif(current_setting('app.current_tenant_id',true),'')::uuid);
REVOKE ALL ON investigation_intents,investigation_transitions FROM PUBLIC,aisoc_app;
CREATE FUNCTION investigation_audit() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
BEGIN
    INSERT INTO public.investigation_transitions(tenant_id,intent_id,generation,execution,knowledge,reason)
    VALUES(NEW.tenant_id,NEW.id,NEW.generation,NEW.execution,NEW.knowledge,NEW.reason);
    RETURN NEW;
END $$;
CREATE TRIGGER investigation_audit AFTER INSERT OR UPDATE OF execution ON investigation_intents
    FOR EACH ROW EXECUTE FUNCTION investigation_audit();

-- Sync and reconciliation retain their existing column grants. No payload reads.
CREATE FUNCTION investigation_signal() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE subject uuid; kind text;
BEGIN
    IF TG_TABLE_NAME='tkg_alert_deliveries' THEN
        subject:=NEW.alert_row_id;
        kind:='alert';
    ELSIF TG_TABLE_NAME='tkg_knowledge_deliveries' THEN
        IF NEW.record_kind<>'case_record' THEN RETURN NEW; END IF;
        subject:=NEW.record_id;
        kind:='case';
    END IF;
    UPDATE public.investigation_intents SET wake=wake+1,
      next_attempt=CASE WHEN owner IS NULL THEN now() ELSE next_attempt END
    WHERE tenant_id=NEW.tenant_id AND execution IN ('waiting','checking','running')
      AND CASE WHEN subject IS NULL THEN NEW.id=ANY(binding_ids)
               ELSE subject_id=subject AND subject_kind=kind END;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION investigation_signal(),investigation_audit() FROM PUBLIC;
CREATE TRIGGER investigation_alert_insert AFTER INSERT ON tkg_alert_deliveries
    FOR EACH ROW EXECUTE FUNCTION investigation_signal();
CREATE TRIGGER investigation_alert_change AFTER UPDATE OF state,receipt_id ON tkg_alert_deliveries
    FOR EACH ROW WHEN ((NEW.state,NEW.receipt_id) IS DISTINCT FROM (OLD.state,OLD.receipt_id))
    EXECUTE FUNCTION investigation_signal();
CREATE TRIGGER investigation_case_insert AFTER INSERT ON tkg_knowledge_deliveries
    FOR EACH ROW EXECUTE FUNCTION investigation_signal();
CREATE TRIGGER investigation_case_change AFTER UPDATE OF state,receipt_id ON tkg_knowledge_deliveries
    FOR EACH ROW WHEN ((NEW.state,NEW.receipt_id) IS DISTINCT FROM (OLD.state,OLD.receipt_id))
    EXECUTE FUNCTION investigation_signal();
CREATE TRIGGER investigation_binding_change AFTER UPDATE OF enabled ON workspace_tkg_bindings
    FOR EACH ROW WHEN (NEW.enabled IS DISTINCT FROM OLD.enabled) EXECUTE FUNCTION investigation_signal();
COMMIT;
