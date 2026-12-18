"""Audited case merge/split and advisory TKG assessment endpoints."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Literal, NoReturn
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import text

from app.api.v1.deps import AuthUser, DBSession
from app.api.v1.endpoints.cases import _resolve_case_id
from app.core.config import settings
from app.db.database import AsyncSessionLocal
from app.services.case_merge import progress
from app.services.case_merge.assessment import assess_merge
from app.services.case_merge.candidates import (
    list_merge_candidates,
    merge_suggestions,
    split_suggestions,
)
from app.services.case_merge.errors import CaseOperationError
from app.services.case_merge.merge import merge_cases, unmerge_case
from app.services.case_merge.split import propose_split, split_case, unsplit_case
from app.services.tkg.evaluation import workspace_config
from app.services.tkg_evaluation.client import TkgClient

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/cases", tags=["case-merge"])
_TASKS: dict[str, asyncio.Task[None]] = {}


class MergeRequest(BaseModel):
    target_case_id: UUID | str
    expected_source_alerts: int = Field(ge=0)
    expected_source_revision: str | None = Field(default=None, max_length=80)
    expected_target_alerts: int | None = Field(default=None, ge=0)
    expected_target_revision: str | None = Field(default=None, max_length=80)
    reason: str | None = Field(default=None, max_length=1200)
    method: Literal["manual", "tkg_suggested", "api"] = "manual"
    assessment: dict[str, Any] | None = None


class SplitGroupRequest(BaseModel):
    alert_ids: list[UUID] = Field(min_length=1, max_length=500)
    title: str | None = Field(default=None, max_length=500)
    severity: Literal["critical", "high", "medium", "low", "info"] | None = None


class SplitRequest(BaseModel):
    groups: list[SplitGroupRequest] = Field(min_length=1, max_length=5)
    expected_parent_alerts: int = Field(ge=1)
    expected_parent_revision: str | None = Field(default=None, max_length=80)
    reason: str | None = Field(default=None, max_length=1200)
    method: Literal["manual", "tkg_suggested", "api"] = "manual"
    allow_singleton: bool = False


class DismissMergeCandidateRequest(BaseModel):
    left_case_id: UUID | str
    right_case_id: UUID | str
    expires_days: int = Field(default=30, ge=1, le=90)


class MergeAssessmentRequest(BaseModel):
    right_case_id: UUID | str
    use_tkg: bool = True


class AssessmentJobSnapshot(BaseModel):
    job_id: str
    state: str
    stage: str
    left_case_id: str
    right_case_id: str
    elapsed_ms: int
    result: dict[str, Any] | None = None
    error: str | None = None


def _actor(user: Any) -> str:
    return str(getattr(user, "email", None) or getattr(user, "user_id", "system"))


def _read_permission(user: Any) -> None:
    if not user.explicit_workspace:
        raise HTTPException(status_code=403, detail="Select an authorized workspace")
    user.require_permission("cases:read")


def _write_permission(user: Any) -> None:
    if not user.explicit_workspace:
        raise HTTPException(status_code=403, detail="Select an authorized workspace")
    user.require_permission("cases:write")


def _raise_operation(error: CaseOperationError) -> NoReturn:
    raise HTTPException(status_code=error.status_code, detail=error.response_detail()) from error


async def _resolve_identifier(
    value: UUID | str,
    db: DBSession,
    user: AuthUser,
) -> UUID:
    return await _resolve_case_id(str(value), db, user.tenant_id)


@router.get("/merge-candidates", summary="Rank active case pairs for analyst merge review")
async def get_merge_candidates(
    db: DBSession,
    user: AuthUser,
    case_id: str | None = Query(default=None),
    include_closed: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=100),
    min_score: float = Query(default=45, ge=0, le=100),
) -> dict[str, Any]:
    _read_permission(user)
    resolved = await _resolve_case_id(case_id, db, user.tenant_id) if case_id else None
    try:
        return await list_merge_candidates(
            db,
            tenant_id=user.tenant_id,
            case_id=resolved,
            include_closed=include_closed,
            limit=limit,
            min_score=min_score,
        )
    except CaseOperationError as exc:
        _raise_operation(exc)


@router.get("/{case_id}/merge-suggestions", summary="Return bounded merge suggestions for one case")
async def get_merge_suggestions(
    case_id: str,
    db: DBSession,
    user: AuthUser,
    limit: int = Query(default=3, ge=1, le=5),
    locale: str = Query(default="en", max_length=8),
) -> dict[str, Any]:
    _read_permission(user)
    del locale
    resolved = await _resolve_case_id(case_id, db, user.tenant_id)
    try:
        return await merge_suggestions(
            db,
            tenant_id=user.tenant_id,
            case_id=resolved,
            limit=limit,
        )
    except CaseOperationError as exc:
        _raise_operation(exc)


@router.get("/{case_id}/split-suggestions", summary="Return bounded local split suggestions")
async def get_split_suggestions(
    case_id: str,
    db: DBSession,
    user: AuthUser,
    limit: int = Query(default=2, ge=1, le=3),
    locale: str = Query(default="en", max_length=8),
) -> dict[str, Any]:
    _read_permission(user)
    del locale
    resolved = await _resolve_case_id(case_id, db, user.tenant_id)
    try:
        return await split_suggestions(
            db,
            tenant_id=user.tenant_id,
            case_id=resolved,
            limit=limit,
        )
    except CaseOperationError as exc:
        _raise_operation(exc)


@router.get("/{case_id}/split-proposal", summary="Build a local split proposal without TKG")
async def get_split_proposal(case_id: str, db: DBSession, user: AuthUser) -> dict[str, Any]:
    _read_permission(user)
    resolved = await _resolve_case_id(case_id, db, user.tenant_id)
    try:
        return await propose_split(db, tenant_id=user.tenant_id, case_id=resolved)
    except CaseOperationError as exc:
        _raise_operation(exc)


@router.post("/{case_id}/merge", summary="Merge one active case into another")
async def merge_case_endpoint(
    case_id: str,
    body: MergeRequest,
    db: DBSession,
    user: AuthUser,
) -> dict[str, Any]:
    _write_permission(user)
    source_id = await _resolve_case_id(case_id, db, user.tenant_id)
    target_id = await _resolve_identifier(body.target_case_id, db, user)
    try:
        result = await merge_cases(
            db,
            tenant_id=user.tenant_id,
            source_id=source_id,
            target_id=target_id,
            expected_source_alerts=body.expected_source_alerts,
            expected_source_revision=body.expected_source_revision,
            expected_target_alerts=body.expected_target_alerts,
            expected_target_revision=body.expected_target_revision,
            actor=_actor(user),
            reason=body.reason,
            method=body.method,
            assessment=body.assessment,
        )
        await db.commit()
        return json.loads(json.dumps(result, default=str))
    except CaseOperationError as exc:
        await db.rollback()
        _raise_operation(exc)
    except Exception:
        await db.rollback()
        raise


@router.post("/{case_id}/unmerge", summary="Reverse the active merge of one source case")
async def unmerge_case_endpoint(case_id: str, db: DBSession, user: AuthUser) -> dict[str, Any]:
    _write_permission(user)
    source_id = await _resolve_case_id(case_id, db, user.tenant_id)
    try:
        result = await unmerge_case(
            db,
            tenant_id=user.tenant_id,
            source_id=source_id,
            actor=_actor(user),
        )
        await db.commit()
        return json.loads(json.dumps(result, default=str))
    except CaseOperationError as exc:
        await db.rollback()
        _raise_operation(exc)
    except Exception:
        await db.rollback()
        raise


@router.post("/{case_id}/split", summary="Split canonical alert groups into new child cases")
async def split_case_endpoint(
    case_id: str,
    body: SplitRequest,
    db: DBSession,
    user: AuthUser,
) -> dict[str, Any]:
    _write_permission(user)
    parent_id = await _resolve_case_id(case_id, db, user.tenant_id)
    try:
        result = await split_case(
            db,
            tenant_id=user.tenant_id,
            parent_id=parent_id,
            groups=[group.model_dump() for group in body.groups],
            expected_parent_alerts=body.expected_parent_alerts,
            expected_parent_revision=body.expected_parent_revision,
            actor=_actor(user),
            reason=body.reason,
            method=body.method,
            allow_singleton=body.allow_singleton,
        )
        await db.commit()
        return json.loads(json.dumps(result, default=str))
    except CaseOperationError as exc:
        await db.rollback()
        _raise_operation(exc)
    except Exception:
        await db.rollback()
        raise


@router.post("/{case_id}/unsplit", summary="Reverse one child split transaction")
async def unsplit_case_endpoint(case_id: str, db: DBSession, user: AuthUser) -> dict[str, Any]:
    _write_permission(user)
    child_id = await _resolve_case_id(case_id, db, user.tenant_id)
    try:
        result = await unsplit_case(
            db,
            tenant_id=user.tenant_id,
            child_id=child_id,
            actor=_actor(user),
        )
        await db.commit()
        return json.loads(json.dumps(result, default=str))
    except CaseOperationError as exc:
        await db.rollback()
        _raise_operation(exc)
    except Exception:
        await db.rollback()
        raise


@router.post("/merge-candidates/dismiss", summary="Dismiss a merge pair for 30 days")
async def dismiss_merge_candidate(
    body: DismissMergeCandidateRequest,
    db: DBSession,
    user: AuthUser,
) -> dict[str, Any]:
    _write_permission(user)
    left = await _resolve_identifier(body.left_case_id, db, user)
    right = await _resolve_identifier(body.right_case_id, db, user)
    if left == right:
        raise HTTPException(status_code=422, detail={"error": "same_case", "reason": "pair must differ"})
    first, second = sorted((left, right), key=str)
    await db.execute(
        text(
            "INSERT INTO case_merge_dismissals ("
            "  tenant_id, left_case_id, right_case_id, dismissed_by, expires_at"
            ") VALUES ("
            "  :tenant_id, :left_id, :right_id, :actor, now() + (:days * interval '1 day')"
            ") ON CONFLICT (tenant_id, left_case_id, right_case_id) DO UPDATE SET "
            "  dismissed_by = EXCLUDED.dismissed_by, dismissed_at = now(), "
            "  expires_at = EXCLUDED.expires_at"
        ).bindparams(
            tenant_id=user.tenant_id,
            left_id=first,
            right_id=second,
            actor=_actor(user),
            days=body.expires_days,
        )
    )
    await db.commit()
    return {"left_case_id": str(first), "right_case_id": str(second), "dismissed": True}


@router.get("/{case_id}/merges", summary="Return merge and split audit history for one case")
async def case_operation_history(case_id: str, db: DBSession, user: AuthUser) -> dict[str, Any]:
    _read_permission(user)
    resolved = await _resolve_case_id(case_id, db, user.tenant_id)
    merges = (
        await db.execute(
            text(
                "SELECT id, target_case_id, source_case_id, method, reason, "
                "       moved_alert_count, assessment, snapshot, merged_by, created_at, "
                "       undone_at, undone_by "
                "FROM case_merges WHERE tenant_id = :tenant_id "
                "  AND (source_case_id = :case_id OR target_case_id = :case_id) "
                "ORDER BY created_at DESC"
            ).bindparams(tenant_id=user.tenant_id, case_id=resolved)
        )
    ).mappings().all()
    splits = (
        await db.execute(
            text(
                "SELECT id, parent_case_id, child_case_id, method, reason, moved_alert_ids, "
                "       proposal, snapshot, split_by, created_at, undone_at, undone_by "
                "FROM case_splits WHERE tenant_id = :tenant_id "
                "  AND (parent_case_id = :case_id OR child_case_id = :case_id) "
                "ORDER BY created_at DESC"
            ).bindparams(tenant_id=user.tenant_id, case_id=resolved)
        )
    ).mappings().all()
    return json.loads(json.dumps({"merges": [dict(row) for row in merges], "splits": [dict(row) for row in splits]}, default=str))


@router.post(
    "/{case_id}/merge-assessments",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=AssessmentJobSnapshot,
    summary="Start an asynchronous TKG-assisted case-pair assessment",
)
async def start_merge_assessment(
    case_id: str,
    body: MergeAssessmentRequest,
    user: AuthUser,
    db: DBSession,
) -> AssessmentJobSnapshot:
    _read_permission(user)
    left_id = await _resolve_case_id(case_id, db, user.tenant_id)
    right_id = await _resolve_identifier(body.right_case_id, db, user)
    job = progress.start(tenant_id=user.tenant_id, left_case_id=left_id, right_case_id=right_id)

    async def execute() -> None:
        client: TkgClient | None = None
        unavailable_reason = "tkg_binding_not_configured"
        try:
            async with AsyncSessionLocal() as session:
                if body.use_tkg:
                    cfg = await workspace_config(session, user.tenant_id, settings)
                    unavailable_reason = cfg.unavailable_reason or unavailable_reason
                    client = TkgClient(cfg) if cfg.configured else None
                result = await assess_merge(
                    session,
                    tenant_id=user.tenant_id,
                    left_id=left_id,
                    right_id=right_id,
                    client=client,
                    job=job,
                    tkg_requested=body.use_tkg,
                    tkg_unavailable_reason=unavailable_reason,
                )
                await session.commit()
                progress.finish(job, result)
        except Exception as exc:  # noqa: BLE001 - job state is the API response
            logger.exception("case merge assessment failed job=%s", job.id)
            progress.fail(job, str(exc) or exc.__class__.__name__)
        finally:
            if client is not None:
                await client.aclose()

    task = asyncio.create_task(execute())
    _TASKS[job.id] = task
    task.add_done_callback(lambda completed, job_id=job.id: _TASKS.pop(job_id, None))
    return AssessmentJobSnapshot(**job.snapshot())


@router.get(
    "/merge-assessments/{job_id}",
    response_model=AssessmentJobSnapshot,
    summary="Read asynchronous case-pair assessment progress",
)
async def get_merge_assessment_job(job_id: str, user: AuthUser) -> AssessmentJobSnapshot:
    _read_permission(user)
    job = progress.get(job_id, tenant_id=user.tenant_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Unknown assessment job id.")
    return AssessmentJobSnapshot(**job.snapshot())
