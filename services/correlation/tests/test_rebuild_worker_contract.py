from pathlib import Path


ENGINE = (
    Path(__file__).resolve().parents[1]
    / "app/services/engine.py"
)
WORKER = (
    Path(__file__).resolve().parents[1]
    / "app/worker.py"
)
PHASES = (
    Path(__file__).resolve().parents[1]
    / "app/services/rebuild_phases.py"
)


def test_worker_exposes_rebuild_generation_lane():
    engine = ENGINE.read_text(encoding="utf-8")
    worker = WORKER.read_text(encoding="utf-8")
    phases = PHASES.read_text(encoding="utf-8")

    assert "_run_rebuild_lane" in engine
    assert "correlation_rebuild_items" in engine
    assert "rebuild_generation" in engine
    assert "correlation_tenant_controls" in worker
    assert "correlation_rebuild_jobs" in worker
    assert "'queued'" in worker
    assert "rebuild_phase_cycle" in engine
    assert "run_rebuild_phase_cycle" in engine
    assert "pausing" in phases
    assert "archiving" in phases
    assert "detaching" in phases
    assert "deleting" in phases
    assert "seeding" in phases
    assert "baselining" not in phases
    assert "correlation_tenant_baselines" not in phases
    assert "policy_profile" not in phases
    assert "finalizing" in phases
    assert "worker_paused=false" in phases
    assert "items.outcome='cased'" in phases
    assert "items.outcome='no_case'" in phases
    assert "RETURNING count(*) OVER ()" not in phases
    assert "correlation.rebuild_phase_cycle_complete" in phases
    assert "correlation.rebuild_batch_complete" in engine
    assert "defer_derived=True" in engine
    assert "rebuild_fast_path=True" in engine
    assert "busy_poll_interval_seconds" in worker
    assert "correlation_pending_work_poll" in worker
    assert "poll_seconds = await self.next_poll_seconds(cycle_claimed=cycle_claimed)" in worker
    assert "case_entity_rebuild_queue" in worker
    assert "correlation_reassessment_queue" in worker
    assert "correlation_rebuild_items" in worker
    assert "busy_poll_interval_seconds" in worker
    assert "jsonb_to_recordset($2::jsonb)" in engine
    assert "WHERE tenant_id=$1" in engine
    assert "rebuild_derived=False" in engine
    assert 'no_case_reasons' in engine
    assert 'below_min_case_alerts' in engine
    assert 'no_correlated_component' in engine
    assert 'no_case_items=jobs.no_case_items + $8' in engine
    assert 'UPDATE correlation_rebuild_items items' in engine
    assert 'AND items.alert_id=ANY($3::uuid[]) \n                 WHERE job_id=$1' not in engine


def test_correlation_tenant_rls_migration_covers_case_and_observation_tables():
    migration = (
        Path(__file__).resolve().parents[2]
        / "api"
        / "migrations"
        / "136_correlation_tenant_rls.sql"
    )
    sql = migration.read_text(encoding="utf-8")

    for table in (
        "aisoc_cases",
        "aisoc_case_comments",
        "aisoc_case_tasks",
        "correlation_observations",
        "correlation_decisions",
        "correlation_reassessment_queue",
    ):
        assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY" in sql
        assert f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY" in sql
        assert f"CREATE POLICY tenant_isolation ON {table}" in sql


def test_engine_bind_scope_and_core_queries_remain_tenant_scoped():
    engine = ENGINE.read_text(encoding="utf-8")

    assert "async with tenant_db_scope(tid):" in engine
    assert "return await self._run_once(tid)" in engine


def test_rebuild_cohort_includes_dedup_losers_and_remains_tenant_scoped():
    phases = PHASES.read_text(encoding="utf-8")

    assert "canonical_alert_id IS NULL" not in phases
    assert "funnel_stage IS DISTINCT FROM 'deduplicated'" not in phases
    assert "a.tenant_id=$1" in phases
    assert "a.tenant_id=$2" in phases
    assert "WHERE tenant_id=$2" in phases
    assert "a.case_id IS NULL" in phases
    assert "INSERT INTO case_dedup_witnesses" in phases
