"""Compact executive-digest snapshots for Copilot prompt grounding."""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from app.services.executive_digest import ExecutiveDigest, build_weekly_digest

logger = logging.getLogger(__name__)

ReportKind = Literal["daily", "weekly", "management", "monthly"]

_DAILY_RE = re.compile(
    r"(daily|today|24\s*h|last\s*24|امروز|روزانه|۲۴\s*ساعت|24\s*ساعت)",
    re.IGNORECASE,
)
_WEEKLY_RE = re.compile(
    r"(weekly|this\s*week|last\s*7|7\s*day|هفتگی|این\s*هفته|۷\s*روز|7\s*روز)",
    re.IGNORECASE,
)
_MONTHLY_RE = re.compile(
    r"(monthly|last\s*month|past\s*month|30\s*day|ماه\s*گذشته|ماهانه|یک\s*ماه|۳۰\s*روز|30\s*روز)",
    re.IGNORECASE,
)
_MGMT_RE = re.compile(
    r"(management|executive|board|ciso|leadership|مدیری|اجرایی|هی[ئء]ت\s*مدیره)",
    re.IGNORECASE,
)
_REPORTISH_RE = re.compile(
    r"(report|digest|brief|summary|summarize|ریپورت|گزارش|وضعیت|خلاصه|بریف|عملکرد|کارکرد)",
    re.IGNORECASE,
)


def detect_report_kind(message: str) -> ReportKind | None:
    """Return which digest window Copilot should ground on, if any."""
    text = (message or "").strip()
    if not text:
        return None

    daily = bool(_DAILY_RE.search(text))
    weekly = bool(_WEEKLY_RE.search(text))
    monthly = bool(_MONTHLY_RE.search(text))
    mgmt = bool(_MGMT_RE.search(text))
    reportish = bool(_REPORTISH_RE.search(text))

    if not (daily or weekly or monthly or mgmt or reportish):
        return None

    if monthly:
        return "monthly"
    if daily and not weekly:
        return "daily"
    if weekly:
        return "weekly" if not mgmt else "management"
    if mgmt:
        return "management"
    # Generic "SOC report / digest" without an explicit window → management pack.
    return "management"


def digest_for_llm(digest: ExecutiveDigest) -> dict[str, Any]:
    """Shrink an ExecutiveDigest to a token-friendly grounding payload."""
    return {
        "period": {
            "start": digest.period.start.isoformat(),
            "end": digest.period.end.isoformat(),
            "label": digest.period.label,
        },
        "headline": digest.headline,
        "alerts": digest.alerts.model_dump(mode="json"),
        "cases": digest.cases.model_dump(mode="json"),
        "mtt": digest.mtt.model_dump(mode="json"),
        "top_tactics": [t.model_dump(mode="json") for t in digest.top_tactics[:5]],
        "top_sources": [s.model_dump(mode="json") for s in digest.top_sources[:5]],
        "high_risk_alerts": [
            {
                "alert_id": a.alert_id,
                "title": a.title,
                "severity": a.severity,
                "ai_score": a.ai_score,
                "mitre_tactics": a.mitre_tactics[:4],
            }
            for a in digest.high_risk_alerts[:8]
        ],
        "automation": digest.automation.model_dump(mode="json"),
        "recommendations": [
            r.model_dump(mode="json") for r in digest.recommendations[:6]
        ],
        "ui": {
            "digest_page": "/reports/digest",
            "alerts": "/alerts",
            "cases": "/cases",
            "soc_funnel": "/soc-funnel",
            "hunt": "/hunt",
            "threat_intel": "/threat-intel",
            "formats": ["json", "html", "pdf"],
        },
    }


def _hours_for_kind(kind: ReportKind) -> int:
    return {
        "daily": 24,
        "weekly": 24 * 7,
        "management": 24 * 7,
        "monthly": 24 * 30,
    }[kind]


async def build_report_digest(
    db: AsyncSession,
    tenant_id: UUID,
    kind: ReportKind,
    *,
    now: datetime | None = None,
) -> ExecutiveDigest:
    """Build a daily/weekly/management/monthly digest window."""
    end = now or datetime.now(UTC)
    start = end - timedelta(hours=_hours_for_kind(kind))
    return await build_weekly_digest(
        db, tenant_id, period_start=start, period_end=end
    )


def _compact_funnel(board: dict[str, Any]) -> dict[str, Any]:
    """Keep funnel board small enough for prompt grounding."""
    stages = board.get("stages") or board.get("columns") or board.get("funnel")
    summary = board.get("summary") or board.get("totals") or {}
    return {
        "summary": summary if isinstance(summary, dict) else {},
        "stages": stages if isinstance(stages, (list, dict)) else {},
        "hours": board.get("hours"),
        "generated_at": board.get("generated_at") or board.get("as_of"),
    }


async def build_copilot_grounding(
    db: AsyncSession,
    tenant_id: UUID,
    kind: ReportKind,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Live digest + optional agentic funnel snapshot for Copilot reports."""
    digest = await build_report_digest(db, tenant_id, kind, now=now)
    payload: dict[str, Any] = {
        "report_kind": kind,
        "digest": digest_for_llm(digest),
        "assistant_mode": "soc_reporting",
    }
    try:
        from app.services.agentic_funnel import funnel_board

        board = await funnel_board(
            db, tenant_id=tenant_id, hours=_hours_for_kind(kind)
        )
        if isinstance(board, dict):
            payload["funnel"] = _compact_funnel(board)
    except Exception:  # noqa: BLE001 — never block chat on funnel failures
        logger.warning(
            "copilot.funnel_grounding_failed tenant_id=%s",
            str(tenant_id).replace("\r", "").replace("\n", " ")[:64],
            exc_info=True,
        )
    return payload


__all__ = [
    "ReportKind",
    "build_copilot_grounding",
    "build_report_digest",
    "detect_report_kind",
    "digest_for_llm",
]
