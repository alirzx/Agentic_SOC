"""Tenant-wide correlation rebuild/reset API."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import text

from app.api.v1.deps import AuthUser, DBSession

router = APIRouter(prefix="/cases/correlation-rebuild", tags=["cases"])


class CorrelationRebuildPreviewRequest(BaseModel):
    scope: Literal["all_cases", "engine_untouched_only"] = "all_cases"


class CorrelationRebuildPreviewResponse(BaseModel):
    job_id: uuid.UUID
    tenant_slug: str
    kind: Literal["reset_rebuild"] = "reset_rebuild"
    scope: Literal["all_cases", "engine_untouched_only"]
    analyst_touched_case_count: int
    engine_untouched_case_count: int
    human_constraint_count: int
    case_count: int
    alert_count: int
    eligible_alert_count: int
    deduplicated_alert_count: int
    suppressed_alert_count: int
    merged_case_count: int
    external_ref_count: int
    jira_pushed_alert_count: int
    comments_count: int
    tasks_count: int
    confirmation_phrase: str
    confirmation_token: str
    expires_at: datetime
    estimated_duration_seconds: int | None = None
    warnings: list[str] = Field(default_factory=list)


class CorrelationRebuildExecuteRequest(BaseModel):
    job_id: uuid.UUID
    confirmation_token: str = Field(min_length=32, max_length=128)
    confirmation_phrase: str = Field(min_length=8, max_length=300)
    acknowledge_external_state: bool = False
    acknowledge_analyst_work: bool = False


class CorrelationRebuildHistoryItem(BaseModel):
    job_id: uuid.UUID
    kind: str
    scope: str
    state: str
    phase: str
    recovery_action: str | None = None
    expected_case_count: int = 0
    expected_alert_count: int = 0
    eligible_alert_count: int = 0
    archived_case_count: int = 0
    deleted_case_count: int = 0
    detached_alert_count: int = 0
    total_items: int = 0
    processed_items: int = 0
    cased_items: int = 0
    no_case_items: int = 0
    deferred_items: int = 0
    failed_items: int = 0
    cases_created: int = 0
    cases_reused: int = 0
    progress_percent: int = 0
    error: str | None = None
    cancel_requested: bool = False
    created_at: datetime
    started_at: datetime | None = None
    rebuild_started_at: datetime | None = None
    completed_at: datetime | None = None
    updated_at: datetime


class CorrelationRebuildProgressResponse(BaseModel):
    job_id: uuid.UUID
    tenant_id: uuid.UUID
    state: str
    phase: str
    recovery_action: str | None = None
    worker_paused: bool = False
    phase_index: int
    phase_count: int = 10
    total_items: int
    processed_items: int
    progress_percent: int
    cased_items: int
    no_case_items: int
    deferred_items: int
    failed_items: int
    handed_off_items: int
    late_arrival_items: int
    cases_created: int
    cases_reused: int
    current_batch: int
    current_alert_id: uuid.UUID | None = None
    throughput_per_minute: float | None = None
    eta_seconds: int | None = None
    last_error: str | None = None
    started_at: datetime | None = None
    updated_at: datetime


async def _require_reset_permission(db: DBSession, user: AuthUser) -> None:
    await user.require_permission_db("correlation:reset", db)


@router.post("/preview", response_model=CorrelationRebuildPreviewResponse)
async def preview_correlation_rebuild(
    body: CorrelationRebuildPreviewRequest,
    db: DBSession,
    user: AuthUser,
) -> CorrelationRebuildPreviewResponse:
    await _require_reset_permission(db, user)
    from app.services.correlation_rebuild import preview_correlation_rebuild

    return await preview_correlation_rebuild(db, user, scope=body.scope)


@router.post("", status_code=status.HTTP_202_ACCEPTED)
async def execute_correlation_rebuild(
    body: CorrelationRebuildExecuteRequest,
    db: DBSession,
    user: AuthUser,
) -> dict:
    await _require_reset_permission(db, user)
    from app.services.correlation_rebuild import execute_correlation_rebuild

    try:
        return await execute_correlation_rebuild(
            db,
            user,
            job_id=body.job_id,
            confirmation_token=body.confirmation_token,
            confirmation_phrase=body.confirmation_phrase,
            acknowledge_external_state=body.acknowledge_external_state,
            acknowledge_analyst_work=body.acknowledge_analyst_work,
        )
    except TimeoutError:
        await db.rollback()
        sanitized = "correlation rebuild timed out while detaching tenant alerts"
        await db.execute(text("""
            UPDATE correlation_rebuild_jobs
               SET state='failed', phase='recovery_required', recovery_action='retry',
                   error=:error, updated_at=now()
             WHERE id=:job_id AND tenant_id=:tenant_id
               AND state NOT IN ('completed','completed_with_warnings','cancelled','cancelled_after_reset')
        """), {"job_id": body.job_id, "tenant_id": user.tenant_id, "error": sanitized})
        await db.commit()
        raise HTTPException(status_code=504, detail=sanitized) from None
    except Exception as exc:
        await db.rollback()
        sanitized = str(exc).replace("\r", " ").replace("\n", " ")[:500]
        await db.execute(text("""
            UPDATE correlation_rebuild_jobs
               SET state='failed', phase='recovery_required', recovery_action='retry',
                   error=:error, updated_at=now()
             WHERE id=:job_id AND tenant_id=:tenant_id
               AND state NOT IN ('completed','completed_with_warnings','cancelled','cancelled_after_reset')
        """), {"job_id": body.job_id, "tenant_id": user.tenant_id, "error": sanitized})
        await db.commit()
        detail = f"correlation rebuild failed: {sanitized}" if sanitized else "correlation rebuild failed"
        raise HTTPException(status_code=500, detail=detail) from exc


@router.get("/active", response_model=CorrelationRebuildProgressResponse | None)
async def get_active_correlation_rebuild(
    db: DBSession,
    user: AuthUser,
) -> CorrelationRebuildProgressResponse | None:
    await _require_reset_permission(db, user)
    from app.services.correlation_rebuild import get_correlation_rebuild_progress

    return await get_correlation_rebuild_progress(db, user, job_id=None)


@router.get("/history", response_model=list[CorrelationRebuildHistoryItem])
async def get_correlation_rebuild_history(
    db: DBSession,
    user: AuthUser,
    limit: int = 25,
) -> list[CorrelationRebuildHistoryItem]:
    await _require_reset_permission(db, user)
    from app.services.correlation_rebuild import list_correlation_rebuild_history

    rows = await list_correlation_rebuild_history(db, user, limit=limit)
    return [CorrelationRebuildHistoryItem.model_validate(row) for row in rows]


@router.get("/{job_id}", response_model=CorrelationRebuildProgressResponse)
async def get_correlation_rebuild_status(
    job_id: str,
    db: DBSession, 
    user: AuthUser,
) -> CorrelationRebuildProgressResponse:
    await _require_reset_permission(db, user)
    try:
        parsed = uuid.UUID(job_id)
    except ValueError:
        raise HTTPException(status_code=422, detail="invalid job_id") from None
    from app.services.correlation_rebuild import get_correlation_rebuild_progress

    result = await get_correlation_rebuild_progress(db, user, job_id=parsed)
    if result is None:
        raise HTTPException(status_code=404, detail="rebuild job not found")
    return result


@router.post("/{job_id}/cancel")
async def cancel_correlation_rebuild(
    job_id: str,
    db: DBSession,
    user: AuthUser,
) -> dict:
    await _require_reset_permission(db, user)
    try:
        parsed = uuid.UUID(job_id)
    except ValueError:
        raise HTTPException(status_code=422, detail="invalid job_id") from None
    from app.services.correlation_rebuild import cancel_correlation_rebuild

    return await cancel_correlation_rebuild(db, user, job_id=parsed)
