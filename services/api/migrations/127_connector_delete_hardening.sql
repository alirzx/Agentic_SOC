BEGIN;

-- Keep connector-owned dependency cleanup indexed. The delete endpoint
-- performs tenant-scoped explicit cleanup before deleting the connector;
-- these indexes prevent the cleanup statements from scanning large tables.
CREATE INDEX IF NOT EXISTS ix_workspace_tkg_bindings_connector
    ON workspace_tkg_bindings (tenant_id, connector_id)
    WHERE connector_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS ix_oauth_states_connector_id
    ON oauth_states (connector_id)
    WHERE connector_id IS NOT NULL;

COMMIT;
