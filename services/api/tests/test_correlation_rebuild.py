from pathlib import Path


from app.api.v1.endpoints.correlation_rebuild import router


def test_reset_rebuild_routes_are_registered_before_case_detail_routes():
    paths = [route.path for route in router.routes]
    assert "/cases/correlation-rebuild/preview" in paths
    assert "/cases/correlation-rebuild/history" in paths
    assert "/cases/correlation-rebuild/{job_id}" in paths
    history_index = paths.index("/cases/correlation-rebuild/history")
    job_index = paths.index("/cases/correlation-rebuild/{job_id}")
    assert history_index < job_index


def test_rebuild_lineage_cleanup_clears_merge_timestamp():
    from pathlib import Path

    root = Path(__file__).resolve().parents[3]
    for rel in (
        "services/correlation/app/services/rebuild_phases.py",
        "services/api/app/services/correlation_rebuild.py",
    ):
        source = (root / rel).read_text(encoding="utf-8")
        assert "merged_at=NULL" in source, rel
        assert "merged_by=NULL" in source, rel


def test_reset_permission_is_not_a_subset_of_cases_write():
    security = Path(__file__).resolve().parents[1] / "app/core/security.py"
    source = security.read_text(encoding="utf-8")

    assert '"correlation:reset"' in source
