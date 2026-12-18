from pathlib import Path

MIGRATION = (
    Path(__file__).resolve().parents[1]
    / "migrations"
    / "110_correlation_streaming_reassessment.sql"
)


def test_migration_110_creates_streaming_state_contract():
    sql = MIGRATION.read_text(encoding="utf-8")

    assert "CREATE TABLE IF NOT EXISTS correlation_observation_token_index" in sql
    assert "CREATE TABLE IF NOT EXISTS correlation_reassessment_queue" in sql
    assert "CREATE TABLE IF NOT EXISTS correlation_decisions" in sql
    assert "FOREIGN KEY (tenant_id, observation_key)" in sql
    assert "PRIMARY KEY (tenant_id, alert_id)" in sql
    assert "trigger_observation_key TEXT NOT NULL" in sql
    assert "target_case_id UUID REFERENCES aisoc_cases(id)" in sql
    assert "ix_correlation_reassessment_ready" in sql
    assert "ix_correlation_decisions_tenant_time" in sql
    assert "evidence_families JSONB" in sql
    assert "evidence_family_count INTEGER" in sql
    assert "candidate_count INTEGER" in sql
    assert "winner_margin INTEGER" in sql
    assert "rebuild_job_id UUID" in sql
    assert "lane IN ('new','active_case','reconsider','rebuild','signal')" in sql
    assert "runtime_config JSONB" in sql
    assert "baseline_version" not in sql
    assert "policy_profile" not in sql
    assert "created_at >= now()" not in sql
