-- Weekly Splunk SIEM structure map used by Case Investigate (siem_investigate).
-- Stores a summarised inventory per tenant + connector — never raw event dumps.

CREATE TABLE IF NOT EXISTS splunk_siem_inventory (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    connector_id    UUID NOT NULL REFERENCES connectors(id) ON DELETE CASCADE,
    inventory       JSONB NOT NULL DEFAULT '{}'::jsonb,
    status          VARCHAR(32) NOT NULL DEFAULT 'ok',
    error           TEXT,
    refreshed_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_splunk_siem_inventory_tenant_connector UNIQUE (tenant_id, connector_id)
);

CREATE INDEX IF NOT EXISTS idx_splunk_siem_inventory_tenant
    ON splunk_siem_inventory (tenant_id);

CREATE INDEX IF NOT EXISTS idx_splunk_siem_inventory_refreshed
    ON splunk_siem_inventory (tenant_id, refreshed_at DESC);

COMMENT ON TABLE splunk_siem_inventory IS
    'Summarised Splunk indexes/sourcetypes/assets/datamodels for LLM SPL proposal.';
