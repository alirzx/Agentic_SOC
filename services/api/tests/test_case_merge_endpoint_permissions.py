from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import pytest
from app.api.v1.deps import CurrentUser
from app.api.v1.endpoints.case_merge import (
    MergeRequest,
    get_merge_candidates,
    merge_case_endpoint,
)
from app.services.case_merge.errors import CaseOperationError
from fastapi import HTTPException


class UnusedDb:
    async def execute(self, *args, **kwargs):
        raise AssertionError("permission guard should fail before database access")


def _user(*, scopes: list[str], explicit_workspace: bool = True) -> CurrentUser:
    return CurrentUser(
        user_id=uuid4(),
        tenant_id=uuid4(),
        role="analyst",
        email="analyst@example.test",
        scopes=scopes,
        workspace_selected=explicit_workspace,
    )


@pytest.mark.asyncio
async def test_merge_candidates_require_cases_read():
    with pytest.raises(HTTPException) as exc:
        await get_merge_candidates(
            db=UnusedDb(),
            user=_user(scopes=[]),
            case_id=None,
            limit=50,
            min_score=45,
        )
    assert exc.value.status_code == 403


@pytest.mark.asyncio
async def test_merge_requires_cases_write():
    with pytest.raises(HTTPException) as exc:
        await merge_case_endpoint(
            case_id=str(uuid4()),
            body=MergeRequest(
                target_case_id=uuid4(),
                expected_source_alerts=1,
                reason="same campaign",
            ),
            db=UnusedDb(),
            user=_user(scopes=[]),
        )
    assert exc.value.status_code == 403


@pytest.mark.asyncio
async def test_case_operation_routes_require_an_explicit_workspace():
    with pytest.raises(HTTPException) as exc:
        await get_merge_candidates(
            db=UnusedDb(),
            user=_user(scopes=["cases:read"], explicit_workspace=False),
            case_id=None,
            limit=50,
            min_score=45,
        )
    assert exc.value.status_code == 403


def test_case_merge_router_is_registered_before_dynamic_case_detail():
    router = (
        Path(__file__).resolve().parents[1]
        / "app"
        / "api"
        / "v1"
        / "router.py"
    ).read_text(encoding="utf-8")
    assert router.index("include_router(case_merge.router)") < router.index(
        "include_router(cases.router)"
    )


def test_operation_error_preserves_machine_code_and_context():
    error = CaseOperationError(
        "unmerge_conflict",
        "alerts changed",
        context={"missing_alert_ids": ["a"]},
    )
    assert error.response_detail() == {
        "error": "unmerge_conflict",
        "reason": "alerts changed",
        "missing_alert_ids": ["a"],
    }
