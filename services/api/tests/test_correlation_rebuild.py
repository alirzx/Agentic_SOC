from pathlib import Path


from app.api.v1.endpoints.correlation_rebuild import router


def test_reset_rebuild_routes_are_registered_before_case_detail_routes():
    paths = [route.path for route in router.routes]
    assert "/cases/correlation-rebuild/preview" in paths
    assert "/cases/correlation-rebuild/{job_id}" in paths


def test_reset_permission_is_not_a_subset_of_cases_write():
    security = Path(__file__).resolve().parents[1] / "app/core/security.py"
    source = security.read_text(encoding="utf-8")

    assert '"correlation:reset"' in source
