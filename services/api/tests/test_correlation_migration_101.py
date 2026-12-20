from pathlib import Path


MIGRATION = (
    Path(__file__).resolve().parents[1]
    / "migrations"
    / "120_correlation_evidence_and_search_windows.sql"
)


def test_migration_120_has_retry_and_search_window_contract():
    sql = MIGRATION.read_text(encoding="utf-8")

    assert "correlation_decision_reason TEXT" in sql
    assert "correlation_retry_at TIMESTAMPTZ" in sql
    assert "correlation_retry_count INTEGER NOT NULL DEFAULT 0" in sql
    assert "correlation_evidence_fingerprint TEXT" in sql
    assert "search_windows JSONB NOT NULL DEFAULT '[]'::jsonb" in sql
    assert "ix_alerts_correlation_retry" in sql
    assert "score_contribution" not in sql
