"""Auto-close stale open cases after a configurable idle window.

Cases stay ``new``/``open`` forever unless an analyst or responder advances
them. This worker ages idle non-terminal cases and closes them with a system
comment so the console does not accumulate week-old graph campaigns.

Policy
------
* ``new`` / ``triaged`` — close when the latest activity is older than N days.
* ``investigating`` / ``contained`` — close when ``updated_at`` is older than
  N days (active work is spared while someone is still touching the case).
* Terminal ``resolved`` / ``closed`` — never touched.

Writes go straight to ``aisoc_cases`` (the public PATCH state machine is
forward-only and cannot jump ``new`` → ``closed``).

Configuration
-------------
``AISOC_CASE_AUTO_CLOSE_ENABLED`` (default false)
``AISOC_CASE_AUTO_CLOSE_DRY_RUN`` (default true)
``AISOC_CASE_AUTO_CLOSE_DAYS`` (default 7)
``AISOC_CASE_AUTO_CLOSE_INTERVAL_SECONDS`` (default 3600)
``AISOC_CASE_AUTO_CLOSE_BATCH_SIZE`` (default 100)
"""

from __future__ import annotations

import asyncio
import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.db.database import AsyncSessionLocal

logger = structlog.get_logger()

__all__ = ["eligible_stale_cases", "run_forever", "run_once"]

# Include legacy/alias spellings writers still emit (`open`, `in_progress`).
_OPEN_IDLE = ("new", "open", "triaged", "pending")
_ACTIVE_IDLE = ("investigating", "in_progress", "contained")
_TERMINAL = ("resolved", "closed")


def eligible_stale_cases(
    rows: list[dict[str, Any]],
    *,
    now: datetime,
    days: int,
) -> list[dict[str, Any]]:
    """Pure filter used by tests — mirror the SQL WHERE semantics."""
    cutoff = now - timedelta(days=max(days, 1))
    out: list[dict[str, Any]] = []
    for row in rows:
        status = str(row.get("status") or "")
        if status in _TERMINAL:
            continue
        opened = row.get("opened_at")
        updated = row.get("updated_at") or opened
        if (status in _OPEN_IDLE + _ACTIVE_IDLE and isinstance(opened, datetime)
                and isinstance(updated, datetime) and max(opened, updated) < cutoff):
            out.append(row)
    return out


async def _fetch_batch(db: AsyncSession, *, days: int, limit: int) -> list[dict[str, Any]]:
    cutoff = datetime.now(UTC) - timedelta(days=max(days, 1))
    result = await db.execute(
        text(
            """
            SELECT id, tenant_id, status, title, opened_at, updated_at, tags
              FROM aisoc_cases
             WHERE tenant_id IS NOT NULL
               AND status IN ('new','open','triaged','pending','investigating','in_progress','contained')
               AND greatest(opened_at, updated_at) < :cutoff
               AND (tags IS NULL OR jsonb_typeof(tags) IN ('object','null'))
             ORDER BY opened_at ASC
             LIMIT :lim
            """
        ).bindparams(cutoff=cutoff, lim=limit)
    )
    return [dict(r) for r in result.mappings().all()]


async def _close_case(
    db: AsyncSession,
    row: dict[str, Any],
    *,
    days: int,
    dry_run: bool,
) -> bool:
    case_id = row["id"]
    tenant_id = row["tenant_id"]
    now = datetime.now(UTC)
    if dry_run:
        logger.info(
            "case_auto_close.dry_run",
            case_id=str(case_id),
            tenant_id=str(tenant_id),
            status=row.get("status"),
            days=days,
        )
        return False

    tags = {
        "auto_closed": True,
        "auto_closed_at": now.isoformat(),
        "auto_closed_reason": f"idle_gt_{days}d",
        "auto_closed_by": "case_auto_close_worker",
    }

    changed = await db.execute(
        text(
            """
            UPDATE aisoc_cases
               SET status = 'closed',
                   closed_at = :now,
                   updated_at = :now,
                   tags = COALESCE(NULLIF(tags, 'null'::jsonb), '{}'::jsonb) || CAST(:tags AS jsonb)
             WHERE id = :id
               AND tenant_id = :tenant_id
               AND status = :previous
               AND status IN ('new','open','triaged','pending','investigating','in_progress','contained')
               AND updated_at = :observed
               AND greatest(opened_at, updated_at) < :cutoff
               AND (tags IS NULL OR jsonb_typeof(tags) IN ('object','null'))
             RETURNING id
            """
        ).bindparams(
            id=case_id,
            tenant_id=tenant_id,
            now=now,
            previous=row["status"],
            observed=row["updated_at"],
            cutoff=now - timedelta(days=max(days, 1)),
            tags=json.dumps(tags),
        )
    )
    if changed.scalar_one_or_none() is None:
        await db.rollback()
        return False
    await db.execute(
        text(
            """
            INSERT INTO aisoc_case_comments
                (id, case_id, tenant_id, author, body, is_system, created_at)
            VALUES (:id, :case_id, :tenant_id, :author, :body, true, :now)
            """
        ).bindparams(
            id=uuid.uuid4(),
            case_id=case_id,
            tenant_id=tenant_id,
            author="aisoc-auto-close",
            body=(
                f"Case auto-closed after {days} day(s) of inactivity "
                f"(previous status={row.get('status')}). "
                "Administrative closure only. Security resolution has not been verified."
            ),
            now=now,
        )
    )
    await db.commit()
    logger.info(
        "case_auto_close.closed",
        case_id=str(case_id),
        tenant_id=str(tenant_id),
        previous_status=row.get("status"),
        days=days,
    )
    return True


async def run_once() -> dict[str, int]:
    """One sweep across all tenants. Returns closed/dry-run counts."""
    days = int(getattr(settings, "CASE_AUTO_CLOSE_DAYS", 7) or 7)
    dry_run = bool(getattr(settings, "CASE_AUTO_CLOSE_DRY_RUN", True))
    limit = int(getattr(settings, "CASE_AUTO_CLOSE_BATCH_SIZE", 100) or 100)
    closed = 0
    considered = 0
    async with AsyncSessionLocal() as db:
        batch = await _fetch_batch(db, days=days, limit=limit)
        considered = len(batch)
        for row in batch:
            if await _close_case(db, row, days=days, dry_run=dry_run):
                closed += 1
    logger.info(
        "case_auto_close.sweep",
        considered=considered,
        closed=closed,
        dry_run=dry_run,
        days=days,
    )
    return {"considered": considered, "closed": closed, "dry_run": int(dry_run)}


async def run_forever() -> None:
    """Long-running loop started from API lifespan."""
    interval = max(60, int(getattr(settings, "CASE_AUTO_CLOSE_INTERVAL_SECONDS", 3600) or 3600))
    logger.info(
        "case_auto_close.started",
        interval_s=interval,
        days=getattr(settings, "CASE_AUTO_CLOSE_DAYS", 7),
        dry_run=getattr(settings, "CASE_AUTO_CLOSE_DRY_RUN", True),
    )
    while True:
        try:
            await run_once()
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 — keep the loop alive
            logger.exception("case_auto_close.sweep_failed")
        await asyncio.sleep(interval)
