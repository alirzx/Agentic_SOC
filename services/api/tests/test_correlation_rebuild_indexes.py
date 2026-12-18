from pathlib import Path


MIGRATION = (
    Path(__file__).resolve().parents[1]
    / "migrations/114_correlation_rebuild_indexes.sql"
)


def test_rebuild_hot_paths_have_indexes():
    sql = MIGRATION.read_text(encoding="utf-8")

    assert "ix_alerts_rebuild_candidate" in sql
    assert "ix_alerts_rebuild_tenant_case" in sql
    assert "ix_aisoc_cases_rebuild_engine_active" in sql
    assert "ix_aisoc_cases_rebuild_lineage" in sql
    assert "ix_rebuild_items_tenant_cursor" in sql
