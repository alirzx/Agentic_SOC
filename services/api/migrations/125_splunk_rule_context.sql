BEGIN;

CREATE TABLE IF NOT EXISTS splunk_rule_context (
    id                        UUID         PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id                 UUID         NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    connector_id              UUID         NOT NULL REFERENCES connectors(id) ON DELETE CASCADE,
    rule_key                  VARCHAR(500) NOT NULL,
    rule_name                 VARCHAR(500) NOT NULL,
    spl                       TEXT,
    title_template            TEXT,
    description_template      TEXT,
    description               TEXT,
    is_enabled                BOOLEAN      NOT NULL DEFAULT TRUE,
    cron_schedule             VARCHAR(255),
    dispatch_earliest         VARCHAR(255),
    dispatch_latest           VARCHAR(255),
    macro_definitions         JSONB        NOT NULL DEFAULT '[]'::jsonb,
    refreshed_at              TIMESTAMPTZ  NOT NULL DEFAULT now(),
    created_at                TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at                TIMESTAMPTZ  NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS ix_splunk_rule_context_tenant_connector_rule
    ON splunk_rule_context (tenant_id, connector_id, rule_key);

CREATE INDEX IF NOT EXISTS ix_splunk_rule_context_freshness
    ON splunk_rule_context (tenant_id, connector_id, refreshed_at DESC);

CREATE INDEX IF NOT EXISTS ix_splunk_rule_context_rule_name
    ON splunk_rule_context (tenant_id, connector_id, lower(rule_name));

ALTER TABLE splunk_rule_context ENABLE ROW LEVEL SECURITY;
ALTER TABLE splunk_rule_context FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS splunk_rule_context_tenant ON splunk_rule_context;
CREATE POLICY splunk_rule_context_tenant ON splunk_rule_context
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

COMMENT ON TABLE splunk_rule_context IS
    'Live saved-search and macro context used to build Simple-mode Splunk llm_payload values.';

COMMENT ON COLUMN splunk_rule_context.rule_key IS
    'Case-folded rule name used for deterministic lookups within one tenant and connector.';

COMMENT ON COLUMN splunk_rule_context.macro_definitions IS
    'Complete non-ignored macro definitions referenced by the saved-search SPL.';

COMMIT;
