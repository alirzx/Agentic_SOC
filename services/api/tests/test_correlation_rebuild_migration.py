from pathlib import Path


MIGRATION_112 = (
    Path(__file__).resolve().parents[1]
    / "migrations"
    / "112_tenant_correlation_rebuild.sql"
)


def test_migration_112_creates_reset_and_rebuild_contract():
    sql112 = MIGRATION_112.read_text(encoding="utf-8")
    sql = sql112

    assert "CREATE TABLE IF NOT EXISTS correlation_rebuild_jobs" in sql
    assert "CREATE TABLE IF NOT EXISTS correlation_rebuild_items" in sql
    assert "CREATE TABLE IF NOT EXISTS correlation_rebuild_archives" in sql
    assert "CREATE TABLE IF NOT EXISTS correlation_rebuild_alert_snapshots" in sql
    assert "CREATE TABLE IF NOT EXISTS correlation_tenant_controls" in sql
    assert "FORCE ROW LEVEL SECURITY" in sql
    assert "app.current_tenant_id" in sql
    assert "correlation:reset" in sql
    assert "correlation_rebuild_phases" in sql
    assert "correlation_rebuild_alert_snapshots" in sql
    assert "correlation_human_constraint_groups" in sql
    assert "correlation_human_constraint_group_members" in sql
    assert "correlation_tenant_baselines" not in sql
    assert "correlation_baseline_frequency" not in sql
    assert "correlation_ambient_defaults" not in sql
    assert "policy_profile" not in sql
    assert "active_baseline_version" not in sql
    assert "baselining" not in sql
