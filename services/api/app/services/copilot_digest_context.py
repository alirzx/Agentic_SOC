"""Compact executive-digest snapshots for Copilot prompt grounding."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from app.services.executive_digest import ExecutiveDigest, build_weekly_digest

ReportKind = Literal["daily", "weekly", "management"]

_DAILY_RE = re.compile(
    r"(daily|today|24\s*h|last\s*24|امروز|روزانه|۲۴\s*ساعت|24\s*ساعت)",
    re.IGNORECASE,
)
_WEEKLY_RE = re.compile(
    r"(weekly|this\s*week|last\s*7|7\s*day|هفتگی|این\s*هفته|۷\s*روز|7\s*روز)",
    re.IGNORECASE,
)
_MGMT_RE = re.compile(
    r"(management|executive|board|ciso|leadership|مدیری|اجرایی|هی[ئء]ت\s*مدیره)",
    re.IGNORECASE,
)
_REPORTISH_RE = re.compile(
    r"(report|digest|brief|summary|summarize|وضعیت|خلاصه|بریف|گزارش)",
    re.IGNORECASE,
)


def detect_report_kind(message: str) -> ReportKind | None:
    """Return which digest window Copilot should ground on, if any."""
    text = (message or "").strip()
    if not text:
        return None

    daily = bool(_DAILY_RE.search(text))
    weekly = bool(_WEEKLY_RE.search(text))
    mgmt = bool(_MGMT_RE.search(text))
    reportish = bool(_REPORTISH_RE.search(text))

    if not (daily or weekly or mgmt or reportish):
        return None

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
            "formats": ["json", "html", "pdf"],
        },
    }


async def build_report_digest(
    db: AsyncSession,
    tenant_id: UUID,
    kind: ReportKind,
    *,
    now: datetime | None = None,
) -> ExecutiveDigest:
    """Build a daily (24h), weekly (7d), or management (7d) digest window."""
    end = now or datetime.now(UTC)
    if kind == "daily":
        start = end - timedelta(days=1)
    else:
        start = end - timedelta(days=7)
    return await build_weekly_digest(
        db, tenant_id, period_start=start, period_end=end
    )


__all__ = [
    "ReportKind",
    "build_report_digest",
    "detect_report_kind",
    "digest_for_llm",
]
