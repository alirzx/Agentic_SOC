BEGIN;
-- A workspace creation transaction records an intent even when TKG is offline.
CREATE TABLE workspace_tkg_provisioning (
    tenant_id uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    state text NOT NULL DEFAULT 'pending' CHECK(state IN
        ('pending','provisioning','ready','retry_scheduled','failed','disabled','conflict')),
    next_attempt timestamptz NOT NULL DEFAULT now(),
    lease_id uuid,
    lease_until timestamptz,
    revision bigint NOT NULL DEFAULT 0,
    attempts integer NOT NULL DEFAULT 0,
    error_code text,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX workspace_tkg_provisioning_due ON workspace_tkg_provisioning(next_attempt,tenant_id);
CREATE TABLE workspace_tkg_kbs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    instance text NOT NULL,
    kb_id uuid NOT NULL,
    tkg_tenant text NOT NULL,
    canonical boolean NOT NULL DEFAULT true,
    ready boolean NOT NULL DEFAULT false,
    UNIQUE(instance,kb_id),
    UNIQUE(tenant_id,instance,kb_id,tkg_tenant)
);
CREATE TABLE workspace_tkg_connector_owners (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    connector_id uuid NOT NULL,
    retired boolean NOT NULL DEFAULT false,
    PRIMARY KEY(tenant_id,connector_id),
    UNIQUE(connector_id)
);
INSERT INTO workspace_tkg_connector_owners(tenant_id,connector_id)
SELECT tenant_id,id FROM connectors;
ALTER TABLE workspace_tkg_bindings DROP CONSTRAINT workspace_tkg_bindings_tenant_id_connector_id_fkey;
ALTER TABLE workspace_tkg_bindings ADD CONSTRAINT workspace_tkg_connector_owner
    FOREIGN KEY(tenant_id,connector_id) REFERENCES workspace_tkg_connector_owners(tenant_id,connector_id);
CREATE FUNCTION tkg_kb_identity_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.id,NEW.tenant_id,NEW.instance,NEW.kb_id,NEW.tkg_tenant) IS DISTINCT FROM
        (OLD.id,OLD.tenant_id,OLD.instance,OLD.kb_id,OLD.tkg_tenant) THEN
        RAISE EXCEPTION 'immutable workspace knowledge ownership';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER tkg_kb_immutable BEFORE UPDATE ON workspace_tkg_kbs
FOR EACH ROW EXECUTE FUNCTION tkg_kb_identity_guard();
CREATE UNIQUE INDEX workspace_tkg_one_canonical ON workspace_tkg_kbs(tenant_id) WHERE canonical;

-- An ambiguous historical tenant keeps all ownership and receipt identities.
INSERT INTO workspace_tkg_kbs(id,tenant_id,instance,kb_id,tkg_tenant,canonical,ready)
SELECT id,tenant_id,instance,kb_id,tkg_tenant,count(*) OVER(PARTITION BY tenant_id)=1,false
FROM workspace_tkg_bindings;
INSERT INTO workspace_tkg_provisioning(tenant_id,state,error_code)
SELECT t.id,CASE WHEN NOT t.is_active THEN 'disabled'
    WHEN (SELECT count(*) FROM workspace_tkg_kbs k WHERE k.tenant_id=t.id)>1 THEN 'conflict'
    ELSE 'pending' END,
    CASE WHEN (SELECT count(*) FROM workspace_tkg_kbs k WHERE k.tenant_id=t.id)>1 THEN 'ambiguous_legacy_ownership' END
FROM tenants t;

ALTER TABLE workspace_tkg_bindings ADD CONSTRAINT workspace_tkg_source_owner
    FOREIGN KEY(tenant_id,instance,kb_id,tkg_tenant)
    REFERENCES workspace_tkg_kbs(tenant_id,instance,kb_id,tkg_tenant);
ALTER TABLE workspace_tkg_bindings DROP CONSTRAINT workspace_tkg_bindings_instance_kb_id_key;
-- Administrative legacy inserts remain supported but may not silently add a second KB.
CREATE FUNCTION tkg_ensure_source_owner() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.connector_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM workspace_tkg_connector_owners c
        WHERE c.tenant_id=NEW.tenant_id AND c.connector_id=NEW.connector_id AND NOT c.retired
    ) THEN RAISE EXCEPTION 'connector is not an active owned source'; END IF;
    INSERT INTO workspace_tkg_kbs(id,tenant_id,instance,kb_id,tkg_tenant,ready)
    VALUES (NEW.id,NEW.tenant_id,NEW.instance,NEW.kb_id,NEW.tkg_tenant,false)
    ON CONFLICT(instance,kb_id) DO NOTHING;
    RETURN NEW;
END $$;
CREATE TRIGGER tkg_source_owner BEFORE INSERT ON workspace_tkg_bindings
FOR EACH ROW EXECUTE FUNCTION tkg_ensure_source_owner();
ALTER TABLE workspace_tkg_bindings ADD COLUMN reconciled_active boolean,
    ADD COLUMN credential_generation bytea,
    ADD COLUMN retired boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT tkg_retired_disabled CHECK(NOT retired OR (NOT enabled AND NOT auto_ingest));
CREATE TABLE workspace_tkg_backfill (
    binding_id uuid PRIMARY KEY REFERENCES workspace_tkg_bindings(id) ON DELETE RESTRICT,
    after_alert_id uuid,
    complete boolean NOT NULL DEFAULT false
);
ALTER TABLE workspace_tkg_backfill ENABLE ROW LEVEL SECURITY;
CREATE POLICY tkg_backfill_scope ON workspace_tkg_backfill USING (
    EXISTS(SELECT 1 FROM workspace_tkg_bindings b WHERE b.id=binding_id
       AND b.tenant_id=NULLIF(current_setting('app.current_tenant_id',true),'')::uuid)
);
REVOKE ALL ON workspace_tkg_backfill FROM aisoc_app;
CREATE FUNCTION tkg_workspace_intent() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
    INSERT INTO public.workspace_tkg_provisioning(tenant_id,state)
    VALUES(NEW.id,CASE WHEN NEW.is_active THEN 'pending' ELSE 'disabled' END)
    ON CONFLICT(tenant_id) DO UPDATE SET
        state=CASE WHEN NOT NEW.is_active THEN 'disabled'
                   WHEN workspace_tkg_provisioning.state='conflict' THEN 'conflict'
                   ELSE 'pending' END,
        revision=workspace_tkg_provisioning.revision+1,next_attempt=now(),updated_at=now();
    RETURN NEW;
END $$;
CREATE TRIGGER tkg_workspace_lifecycle AFTER INSERT OR UPDATE OF name,is_active ON tenants
FOR EACH ROW EXECUTE FUNCTION tkg_workspace_intent();
CREATE FUNCTION tkg_connector_lifecycle() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
    IF TG_OP='DELETE' THEN
        UPDATE public.workspace_tkg_connector_owners SET retired=true
        WHERE tenant_id=OLD.tenant_id AND connector_id=OLD.id;
        UPDATE public.workspace_tkg_bindings SET enabled=false,auto_ingest=false,retired=true
        WHERE tenant_id=OLD.tenant_id AND connector_id=OLD.id;
        UPDATE public.workspace_tkg_provisioning SET next_attempt=now(),revision=revision+1,state=CASE WHEN state='ready' THEN 'pending' ELSE state END WHERE tenant_id=OLD.tenant_id;
        RETURN OLD;
    END IF;
    IF TG_OP='INSERT' THEN
        INSERT INTO public.workspace_tkg_connector_owners(tenant_id,connector_id)
        VALUES(NEW.tenant_id,NEW.id);
    END IF;
    UPDATE public.workspace_tkg_provisioning SET next_attempt=now(),revision=revision+1,state=CASE WHEN state='ready' THEN 'pending' ELSE state END WHERE tenant_id=NEW.tenant_id;
    RETURN NEW;
END $$;
CREATE FUNCTION tkg_connector_identity_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.id,NEW.tenant_id,NEW.connector_type) IS DISTINCT FROM
        (OLD.id,OLD.tenant_id,OLD.connector_type) THEN
        RAISE EXCEPTION 'connector ownership and type are immutable';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER tkg_connector_immutable BEFORE UPDATE OF id,tenant_id,connector_type ON connectors
FOR EACH ROW EXECUTE FUNCTION tkg_connector_identity_guard();
CREATE TRIGGER tkg_connector_created_or_changed AFTER INSERT OR UPDATE OF is_enabled ON connectors
FOR EACH ROW EXECUTE FUNCTION tkg_connector_lifecycle();
CREATE TRIGGER tkg_connector_retired BEFORE DELETE ON connectors
FOR EACH ROW EXECUTE FUNCTION tkg_connector_lifecycle();
ALTER TABLE workspace_tkg_connector_owners ENABLE ROW LEVEL SECURITY;
CREATE POLICY tkg_connector_owner_scope ON workspace_tkg_connector_owners
    USING(tenant_id=NULLIF(current_setting('app.current_tenant_id',true),'')::uuid);
REVOKE ALL ON workspace_tkg_connector_owners FROM aisoc_app;
GRANT SELECT ON workspace_tkg_connector_owners TO aisoc_app;
ALTER TABLE workspace_tkg_provisioning ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspace_tkg_kbs ENABLE ROW LEVEL SECURITY;
CREATE POLICY tkg_provision_scope ON workspace_tkg_provisioning
    USING(tenant_id=NULLIF(current_setting('app.current_tenant_id',true),'')::uuid);
CREATE POLICY tkg_kb_scope ON workspace_tkg_kbs
    USING(tenant_id=NULLIF(current_setting('app.current_tenant_id',true),'')::uuid);
REVOKE ALL ON workspace_tkg_provisioning,workspace_tkg_kbs FROM aisoc_app;
GRANT SELECT ON workspace_tkg_provisioning,workspace_tkg_kbs TO aisoc_app;
-- Prevent new submissions for inactive workspaces without deleting historical data.
CREATE FUNCTION tkg_active_workspace() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
    -- Imported receipts are evidence. Only fresh work needs an active connector.
    IF NEW.receipt_id IS NOT NULL AND NEW.state IN ('bound','pending_materialization','quarantined') THEN
        RETURN NEW;
    END IF;
    IF NOT EXISTS(SELECT 1 FROM tenants WHERE id=NEW.tenant_id AND is_active)
       OR NOT EXISTS(SELECT FROM workspace_tkg_bindings b JOIN connectors c
           ON (c.tenant_id,c.id)=(b.tenant_id,b.connector_id)
           WHERE b.id=NEW.binding_id AND b.tenant_id=NEW.tenant_id AND c.is_enabled) THEN
        RETURN NULL;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER tkg_active_delivery BEFORE INSERT ON tkg_alert_deliveries FOR EACH ROW EXECUTE FUNCTION tkg_active_workspace();
-- Dedicated non-login group role. Operators bind only the provisioning login.
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='aisoc_tkg_provisioner') THEN
        CREATE ROLE aisoc_tkg_provisioner NOLOGIN;
    END IF;
END $$;
GRANT USAGE ON SCHEMA public TO aisoc_tkg_provisioner;
GRANT SELECT(id,name,is_active) ON tenants TO aisoc_tkg_provisioner;
GRANT SELECT(id,tenant_id,connector_type,is_enabled) ON connectors TO aisoc_tkg_provisioner;
GRANT SELECT(tenant_id,observation_key,alert_ids) ON correlation_observations TO aisoc_tkg_provisioner;
GRANT SELECT ON alerts TO aisoc_tkg_provisioner;
GRANT SELECT,UPDATE ON workspace_tkg_provisioning TO aisoc_tkg_provisioner;
GRANT SELECT,INSERT,UPDATE ON workspace_tkg_kbs,workspace_tkg_bindings,workspace_tkg_backfill TO aisoc_tkg_provisioner;
GRANT SELECT ON workspace_tkg_connector_owners TO aisoc_tkg_provisioner;
GRANT SELECT,INSERT ON tkg_alert_deliveries TO aisoc_tkg_provisioner;
CREATE POLICY tkg_provision_claim ON workspace_tkg_provisioning TO aisoc_tkg_provisioner USING(true) WITH CHECK(true);
COMMIT;
