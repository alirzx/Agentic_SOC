from pathlib import Path

MIGRATION = (
    Path(__file__).resolve().parents[2]
    / "api"
    / "migrations"
    / "096_correlation_rule_catalog.sql"
)


def test_migration_096_defines_tenant_safe_catalog_scope():
    sql = MIGRATION.read_text(encoding="utf-8")

    for required in (
        "ADD COLUMN IF NOT EXISTS tenant_id UUID",
        "ADD COLUMN IF NOT EXISTS scope VARCHAR(16)",
        "ADD COLUMN IF NOT EXISTS schema_hash CHAR(64)",
        "ADD COLUMN IF NOT EXISTS source_version VARCHAR(32)",
        "ix_correlation_rule_catalog_global_rule_name",
        "ix_correlation_rule_catalog_tenant_rule_name",
        "correlation_rule_catalog_runtime_scope_check",
    ):
        assert required in sql


def test_consolidated_migration_does_not_promote_orphan_runtime_rows():
    sql = MIGRATION.read_text(encoding="utf-8")

    assert "DELETE FROM correlation_rule_catalog" in sql
    assert "WHERE source = 'runtime'" in sql
    assert "AND c.tenant_id IS NULL" in sql


def test_cleanup_audit_uses_hash_chain_and_flags_cases_for_review():
    engine = MIGRATION.parents[2] / "correlation" / "app" / "services" / "engine.py"
    sql = engine.read_text(encoding="utf-8")

    # The cleanup path no longer deletes Cases or detaches alerts. It only tags
    # an empty Case as needs_review and records an audit entry in the hash chain.
    assert "INSERT INTO audit_log" in sql
    assert "prev_hash" in sql
    assert "entry_hash" in sql
    assert "correlation.case_needs_review" in sql
    assert '"needs_review": true' in sql
    assert "DELETE FROM aisoc_cases" not in sql
    assert "case_id=NULL" not in sql
    assert "SET LOCAL" not in sql or "set_config('app.current_tenant_id'" in sql


def test_engine_terminal_no_case_paths_clear_owner_and_exclude_stale_claims():
    engine = MIGRATION.parents[2] / "correlation" / "app" / "services" / "engine.py"
    sql = engine.read_text(encoding="utf-8")

    assert "correlation_owner = NULL" in sql
    assert "correlation_claimed_at = NULL" in sql
    assert "correlation_state IS DISTINCT FROM 'no_case'" in sql
    assert "correlation_state IS DISTINCT FROM 'deferred'" in sql
    assert "correlation_retry_at IS NULL" in sql
    assert "correlation_retry_at <= now()" in sql
    assert "correlation_evidence_fingerprint" in sql


def test_migration_093_backfill_supplies_explicit_workspace_ids():
    migration = MIGRATION.parents[0] / "093_workspace_memberships.sql"
    sql = migration.read_text(encoding="utf-8")

    assert "ALTER COLUMN id SET DEFAULT gen_random_uuid()" in sql
    assert "ALTER COLUMN created_at SET DEFAULT now()" in sql
    assert "ALTER COLUMN updated_at SET DEFAULT now()" in sql
    assert "ALTER COLUMN created_at SET NOT NULL" in sql
    assert "ALTER COLUMN updated_at SET NOT NULL" in sql
    assert "INSERT INTO workspace_memberships (id, user_id, tenant_id, role)" in sql
    assert "SELECT gen_random_uuid(), u.id, u.tenant_id, 'owner'" in sql


def test_load_context_passes_only_sql_placeholder_arguments():
    engine = MIGRATION.parents[2] / "correlation" / "app" / "services" / "engine.py"
    sql = engine.read_text(encoding="utf-8")

    start = sql.find("async def _load_context")
    end = sql.find("async def _load_role_overrides", start)
    method = sql[start:end]

    assert "settings.normalizer_version," in method
    assert "settings.triage_grace_seconds," in method
    assert "settings.max_alerts_per_cycle," in method


def test_migration_101_adds_retry_and_search_window_contract():
    migration = MIGRATION.parents[0] / "101_correlation_evidence_and_search_windows.sql"
    sql = migration.read_text(encoding="utf-8")

    assert "correlation_retry_at TIMESTAMPTZ" in sql
    assert "correlation_evidence_fingerprint TEXT" in sql
    assert "search_windows JSONB NOT NULL DEFAULT '[]'::jsonb" in sql


def test_migration_100_clears_no_case_owners_and_reconciles_suppressed_members():
    migration = MIGRATION.parents[0] / "100_correlation_dedup_hardening.sql"
    sql = migration.read_text(encoding="utf-8")

    assert "ADD COLUMN IF NOT EXISTS correlation_evidence_version TEXT" in sql
    assert "ADD COLUMN IF NOT EXISTS correlation_no_case_at TIMESTAMPTZ" in sql
    assert "correlation_owner = NULL" in sql
    assert "correlation_claimed_at = NULL" in sql
    assert "funnel_stage = 'suppressed'" in sql
    assert "correlation_state = 'suppressed'" in sql


def test_consolidated_seed_uses_partial_unique_conflict():
    seed = (
        MIGRATION.parents[0]
        / "097_correlation_rule_catalog_seed.sql"
    ).read_text(encoding="utf-8")

    assert "ON CONFLICT (rule_name) WHERE tenant_id IS NULL DO UPDATE SET" in seed
    assert "WHERE correlation_rule_catalog.source = 'security_content'" in seed
