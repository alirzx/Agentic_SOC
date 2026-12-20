from pathlib import Path


SERVICE = (
    Path(__file__).resolve().parents[1]
    / "app/services/correlation_rebuild.py"
)
ENDPOINT = (
    Path(__file__).resolve().parents[1]
    / "app/api/v1/endpoints/correlation_rebuild.py"
)


def test_reset_service_is_tenant_scoped_and_requires_confirmation():
    source = SERVICE.read_text(encoding="utf-8")

    assert "WHERE tenant_id=:tenant_id" in source
    assert "confirmation_token_hash" in source
    assert "confirmation_phrase" in source
    assert "correlation_rebuild_jobs" in source
    assert 'SELECT id, state, phase' in source
    assert 'state=\'confirm_required\'' in source
    assert 'UPDATE alerts a' in source
    assert 'WHERE {reset_where}' in source
    assert "interval '5 minutes'" in source
    assert "correlation_rebuild.queued" in source
    assert "correlation_rebuild.preview_ready" in source


def test_reset_execute_is_enqueue_only():
    source = SERVICE.read_text(encoding="utf-8")
    execute_source = source.split("async def execute_correlation_rebuild", 1)[1]
    execute_source = execute_source.split("async def get_correlation_rebuild_progress", 1)[0]

    assert "state='queued'" in execute_source
    assert "phase='pausing'" in execute_source
    assert "gzip.compress" not in execute_source
    assert "UPDATE alerts a" not in execute_source
    assert "DELETE FROM aisoc_cases" not in execute_source
    assert "INSERT INTO correlation_rebuild_items" not in execute_source


def test_reset_endpoint_requires_dedicated_permission():
    source = ENDPOINT.read_text(encoding="utf-8")

    assert 'require_permission_db("correlation:reset", db)' in source
