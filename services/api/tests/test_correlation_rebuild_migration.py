from pathlib import Path


MIGRATION_128 = (
    Path(__file__).resolve().parents[1]
    / "migrations"
    / "128_tenant_correlation_rebuild.sql"
)


def test_migration_128_creates_reset_and_rebuild_contract():
    sql128 = MIGRATION_128.read_text(encoding="utf-8")
    sql = sql128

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


def test_rebuild_cohort_includes_dedup_losers_and_remains_tenant_scoped():
    source = (MIGRATION_128.parents[1] / "app" / "services" / "correlation_rebuild.py").read_text(encoding="utf-8")

    assert "canonical_alert_id IS NULL" not in source
    assert "funnel_stage IS DISTINCT FROM 'deduplicated'" not in source
    assert "a.tenant_id=:tenant_id" in source
    assert "WHERE tenant_id=:tenant_id" in source

    preview = source.split("async def preview_correlation_rebuild", 1)[1]
    preview = preview.split("async def _legacy_execute_correlation_rebuild", 1)[0]
    eligible_query_pos = preview.find("eligible_result = await db.execute")
    all_scope_pos = preview.find("eligible_scope_filter = \"\"")
    assert eligible_query_pos > all_scope_pos
    assert preview[eligible_query_pos:].startswith(
        "eligible_result = await db.execute"
    )
