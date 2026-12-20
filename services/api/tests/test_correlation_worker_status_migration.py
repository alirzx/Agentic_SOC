from pathlib import Path


MIGRATION = (
    Path(__file__).resolve().parents[1]
    / "migrations"
    / "121_correlation_worker_status.sql"
)


def test_correlation_worker_status_migration_is_idempotent_and_tenant_scoped():
    sql = MIGRATION.read_text(encoding="utf-8")

    assert "BEGIN;" in sql
    assert "COMMIT;" in sql
    assert "CREATE TABLE IF NOT EXISTS correlation_worker_status" in sql
    assert "CREATE TABLE IF NOT EXISTS correlation_tenant_status" in sql
    assert "tenant_id        UUID" in sql.replace("tenant_id             ", "tenant_id        ")
    assert "REFERENCES tenants(id) ON DELETE CASCADE" in sql
    assert "correlation_worker_status_status_check" in sql
    assert "'started', 'healthy', 'degraded', 'stopped', 'disabled'" in sql
