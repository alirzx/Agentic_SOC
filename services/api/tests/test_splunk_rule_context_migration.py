from pathlib import Path


MIGRATION = Path(__file__).resolve().parents[1] / "migrations" / "108_splunk_rule_context.sql"
DELETE_HARDENING_MIGRATION = Path(__file__).resolve().parents[1] / "migrations" / "109_connector_delete_hardening.sql"


def test_migration_108_persists_complete_splunk_rule_context():
    sql = MIGRATION.read_text(encoding="utf-8")
    normalized = " ".join(sql.split())

    assert "CREATE TABLE IF NOT EXISTS splunk_rule_context" in normalized
    assert "tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE" in normalized
    assert "connector_id UUID NOT NULL REFERENCES connectors(id) ON DELETE CASCADE" in normalized
    assert "rule_key VARCHAR(500) NOT NULL" in normalized
    assert "spl TEXT" in normalized
    assert "title_template TEXT" in normalized
    assert "description_template TEXT" in normalized
    assert "is_enabled BOOLEAN NOT NULL DEFAULT TRUE" in normalized
    assert "cron_schedule VARCHAR(255)" in normalized
    assert "dispatch_earliest VARCHAR(255)" in normalized
    assert "dispatch_latest VARCHAR(255)" in normalized
    assert "macro_definitions JSONB NOT NULL DEFAULT '[]'::jsonb" in normalized
    assert "refreshed_at TIMESTAMPTZ NOT NULL DEFAULT now()" in normalized
    assert "ix_splunk_rule_context_tenant_connector_rule" in normalized
    assert "ix_splunk_rule_context_freshness" in normalized
    assert "ALTER TABLE splunk_rule_context ENABLE ROW LEVEL SECURITY" in normalized
    assert "CREATE POLICY splunk_rule_context_tenant" in normalized

    correlation_only_columns = (
        "security_domain",
        "output_fields",
        "field_kinds",
        "observation_shape",
        "observation_key_columns",
        "key_columns_by_kind",
        "rule_id",
    )
    for column in correlation_only_columns:
        assert column not in normalized


def test_migration_109_hardens_connector_deletion():
    sql = DELETE_HARDENING_MIGRATION.read_text(encoding="utf-8")
    normalized = " ".join(sql.split())

    assert "ix_workspace_tkg_bindings_connector" in normalized
    assert "ix_oauth_states_connector_id" in normalized
    assert "ALTER TABLE workspace_tkg_bindings" not in normalized
    assert "ALTER TABLE tkg_alert_deliveries" not in normalized
