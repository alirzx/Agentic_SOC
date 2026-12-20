from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "migrations" / "122_case_merge_split.sql"
SERVICE_DIR = ROOT / "app" / "services" / "case_merge"


def test_migration_defines_reversible_tenant_scoped_case_operations():
    sql = MIGRATION.read_text(encoding="utf-8")
    assert sql.startswith("-- 122_case_merge_split.sql")
    assert "BEGIN;" in sql and "COMMIT;" in sql
    for table in ("case_merges", "case_splits", "case_merge_dismissals", "case_merge_evidence"):
        assert f"CREATE TABLE IF NOT EXISTS {table}" in sql
    assert "REFERENCES tenants(id) ON DELETE CASCADE" in sql
    assert "REFERENCES aisoc_cases(id)" in sql
    assert "REFERENCES cases(id)" not in sql
    assert "manual_split" in sql


def test_transaction_services_use_canonical_alerts_and_live_case_tables():
    merge = (SERVICE_DIR / "merge.py").read_text(encoding="utf-8")
    split = (SERVICE_DIR / "split.py").read_text(encoding="utf-8")
    for source in (merge, split):
        assert "canonical_alert_id IS NULL" in source
        assert "funnel_stage IS DISTINCT FROM 'deduplicated'" in source
        assert "tenant_id = :tenant_id" in source
        assert "case_timeline_events" not in source
        assert "db.commit" not in source
        assert "REFERENCES cases" not in source
