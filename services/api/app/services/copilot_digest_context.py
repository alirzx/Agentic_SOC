"""Compact executive-digest snapshots for Copilot prompt grounding."""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import UUID

from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alert import Alert
from app.models.aisoc_case import AiSOCCase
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
_DIGIT_MAP = str.maketrans("۰۱۲۳۴۵۶۷۸۹", "0123456789")
_NUMBER_WORDS = {
    "یک": 1,
    "دو": 2,
    "سه": 3,
    "چهار": 4,
    "پنج": 5,
    "شش": 6,
    "one": 1,
    "two": 2,
    "three": 3,
    "four": 4,
    "five": 5,
    "six": 6,
}
_MONTHS_RE = re.compile(
    r"(?P<n>\d+|یک|دو|سه|چهار|پنج|شش|one|two|three|four|five|six)\s*(?:ماه|months?)",
    re.IGNORECASE,
)
_WEEKS_RE = re.compile(
    r"(?P<n>\d+|یک|دو|سه|چهار|one|two|three|four)\s*(?:هفته|weeks?)",
    re.IGNORECASE,
)
_DAYS_RE = re.compile(r"(?P<n>\d+)\s*(?:روز|days?)", re.IGNORECASE)

# Fixed search needles. Never built from raw user text.
_THEME_NEEDLES: dict[str, tuple[str, ...]] = {
    "webshell": ("%webshell%", "%web shell%", "%web-shell%", "%وبشل%", "%وب‌شل%", "%php2shell%"),
    "shell": ("%shell%", "%cmd.exe%", "%/bin/sh%", "%/bin/bash%", "%reverse shell%"),
    "rce": ("%rce%", "%remote code%", "%code execution%", "%command injection%"),
    "powershell": ("%powershell%", "%pwsh%"),
    "php": ("%php%",),
    "node": ("%node.js%", "%nodejs%"),
    "path_traversal": ("%path traversal%", "%directory traversal%"),
}
_THEME_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("webshell", re.compile(r"web\s*-?\s*shell|webshell|وب[\s\-\u200c]*شل|php2shell", re.IGNORECASE)),
    ("rce", re.compile(r"\brce\b|remote\s+code|code\s+execution|command\s+injection", re.IGNORECASE)),
    ("powershell", re.compile(r"powershell|pwsh", re.IGNORECASE)),
    ("php", re.compile(r"\bphp\b", re.IGNORECASE)),
    ("node", re.compile(r"node\.?js|\bnodejs\b", re.IGNORECASE)),
    ("path_traversal", re.compile(r"path\s*traversal|directory\s*traversal", re.IGNORECASE)),
    ("shell", re.compile(r"\bshell\b|شل", re.IGNORECASE)),
)
_MAX_WINDOW_DAYS = 90
_EVIDENCE_ALERT_CAP = 40
_EVIDENCE_CASE_CAP = 15


def _parse_count(raw: str) -> int | None:
    token = (raw or "").strip().lower()
    if token.isdigit():
        return int(token)
    return _NUMBER_WORDS.get(token)


def requested_window_days(message: str) -> int | None:
    """Explicit lookback in the user message. Kind defaults apply when absent."""
    text = (message or "").translate(_DIGIT_MAP)
    months = _MONTHS_RE.search(text)
    if months:
        count = _parse_count(months.group("n"))
        if count:
            return min(max(count * 30, 1), _MAX_WINDOW_DAYS)
    weeks = _WEEKS_RE.search(text)
    if weeks:
        count = _parse_count(weeks.group("n"))
        if count:
            return min(max(count * 7, 1), _MAX_WINDOW_DAYS)
    days = _DAYS_RE.search(text)
    if days:
        count = _parse_count(days.group("n"))
        if count:
            return min(max(count, 1), _MAX_WINDOW_DAYS)
    return None


def detect_investigation_themes(message: str) -> list[str]:
    """Attack themes the report must investigate, in stable order."""
    text = message or ""
    found: list[str] = []
    for name, pattern in _THEME_PATTERNS:
        if pattern.search(text) and name not in found:
            found.append(name)
    return found


def _needles_for(themes: list[str]) -> list[str]:
    needles: list[str] = []
    for theme in themes:
        for needle in _THEME_NEEDLES.get(theme, ()):
            if needle not in needles:
                needles.append(needle)
    return needles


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


def _window_hours(kind: ReportKind, message: str) -> int:
    days = requested_window_days(message)
    if days is None:
        return _hours_for_kind(kind)
    return days * 24


def _short(value: str | None, limit: int) -> str:
    text = " ".join((value or "").split())
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"


def _names(value: Any, limit: int = 6) -> list[str]:
    if not isinstance(value, list):
        return []
    out: list[str] = []
    for item in value:
        text = str(item).strip()
        if text and text not in out:
            out.append(text[:120])
        if len(out) >= limit:
            break
    return out


def _like_any(column: Any, needles: list[str]) -> Any:
    return or_(*[column.ilike(needle) for needle in needles])


def _alert_filters(tenant_id: UUID, start: datetime, end: datetime, needles: list[str]) -> list[Any]:
    filters: list[Any] = [
        Alert.tenant_id == tenant_id,
        Alert.created_at >= start,
        Alert.created_at < end,
        Alert.canonical_alert_id.is_(None),
    ]
    if needles:
        filters.append(
            or_(
                _like_any(Alert.title, needles),
                _like_any(func.coalesce(Alert.rule_name, ""), needles),
                _like_any(func.coalesce(Alert.description, ""), needles),
                _like_any(func.coalesce(Alert.narrative, ""), needles),
            )
        )
    return filters


def _alert_row(row: Any) -> dict[str, Any]:
    evidence = row.narrative or row.description or row.ai_summary or ""
    return {
        "alert_id": str(row.id),
        "title": _short(row.title, 180),
        "rule_name": _short(row.rule_name, 120),
        "severity": row.severity,
        "status": row.status,
        "disposition": row.disposition,
        "funnel_stage": row.funnel_stage,
        "event_time": row.event_time.isoformat() if row.event_time else None,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "ai_score": row.ai_score,
        "hosts": _names(row.affected_hosts),
        "users": _names(row.affected_users),
        "mitre_tactics": _names(row.mitre_tactics, 4),
        "case_id": str(row.case_id) if row.case_id else None,
        "evidence": _short(evidence, 420),
    }


def _clusters(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, dict[str, Any]] = {}
    for row in rows:
        key = row.get("rule_name") or row.get("title") or "untitled"
        bucket = grouped.setdefault(
            key,
            {
                "rule": key,
                "count": 0,
                "severities": {},
                "statuses": {},
                "dispositions": {},
                "hosts": [],
                "users": [],
                "first_seen": row.get("event_time") or row.get("created_at"),
                "last_seen": row.get("event_time") or row.get("created_at"),
                "case_ids": [],
            },
        )
        bucket["count"] += 1
        for field, label in (("severity", "severities"), ("status", "statuses"), ("disposition", "dispositions")):
            value = row.get(field) or "unknown"
            bucket[label][value] = bucket[label].get(value, 0) + 1
        for host in row.get("hosts") or []:
            if host not in bucket["hosts"] and len(bucket["hosts"]) < 8:
                bucket["hosts"].append(host)
        for user in row.get("users") or []:
            if user not in bucket["users"] and len(bucket["users"]) < 8:
                bucket["users"].append(user)
        seen = row.get("event_time") or row.get("created_at")
        if seen and (bucket["first_seen"] is None or seen < bucket["first_seen"]):
            bucket["first_seen"] = seen
        if seen and (bucket["last_seen"] is None or seen > bucket["last_seen"]):
            bucket["last_seen"] = seen
        case_id = row.get("case_id")
        if case_id and case_id not in bucket["case_ids"] and len(bucket["case_ids"]) < 6:
            bucket["case_ids"].append(case_id)
    return sorted(grouped.values(), key=lambda item: item["count"], reverse=True)[:12]


async def build_report_digest(
    db: AsyncSession,
    tenant_id: UUID,
    kind: ReportKind,
    *,
    now: datetime | None = None,
    message: str = "",
) -> ExecutiveDigest:
    """Build a daily/weekly/management/monthly digest window."""
    end = now or datetime.now(UTC)
    start = end - timedelta(hours=_window_hours(kind, message))
    return await build_weekly_digest(
        db, tenant_id, period_start=start, period_end=end
    )


async def build_theme_evidence(
    db: AsyncSession,
    tenant_id: UUID,
    *,
    start: datetime,
    end: datetime,
    message: str,
) -> dict[str, Any]:
    """Tenant-scoped alert/case evidence for the report the user actually asked for.

    The digest counts are not enough to explain shell, webshell, RCE, or
    PowerShell activity. This query is the investigation: matching rows,
    clustered, with host, time, status, and disposition already resolved.
    """
    themes = detect_investigation_themes(message)
    needles = _needles_for(themes)
    filters = _alert_filters(tenant_id, start, end, needles)
    total = int(
        (
            await db.execute(select(func.count()).select_from(Alert).where(and_(*filters)))
        ).scalar()
        or 0
    )
    result = await db.execute(
        select(
            Alert.id,
            Alert.title,
            Alert.rule_name,
            Alert.severity,
            Alert.status,
            Alert.disposition,
            Alert.funnel_stage,
            Alert.event_time,
            Alert.created_at,
            Alert.ai_score,
            Alert.affected_hosts,
            Alert.affected_users,
            Alert.mitre_tactics,
            Alert.case_id,
            Alert.narrative,
            Alert.description,
            Alert.ai_summary,
        )
        .where(and_(*filters))
        .order_by(Alert.created_at.desc())
        .limit(200 if needles else _EVIDENCE_ALERT_CAP)
    )
    alerts = [_alert_row(row) for row in result.all()]
    shown = alerts[:_EVIDENCE_ALERT_CAP]

    case_filters = [
        AiSOCCase.tenant_id == tenant_id,
        AiSOCCase.created_at >= start,
        AiSOCCase.created_at < end,
    ]
    if needles:
        case_filters.append(
            or_(
                _like_any(AiSOCCase.title, needles),
                _like_any(func.coalesce(AiSOCCase.description, ""), needles),
            )
        )
    case_rows = (
        await db.execute(
            select(
                AiSOCCase.id,
                AiSOCCase.case_number,
                AiSOCCase.title,
                AiSOCCase.status,
                AiSOCCase.severity,
                AiSOCCase.opened_at,
                AiSOCCase.closed_at,
                AiSOCCase.description,
            )
            .where(and_(*case_filters))
            .order_by(AiSOCCase.created_at.desc())
            .limit(_EVIDENCE_CASE_CAP)
        )
    ).all()
    cases = [
        {
            "case_id": str(row.id),
            "case_number": row.case_number,
            "title": _short(row.title, 180),
            "status": row.status,
            "severity": row.severity,
            "opened_at": row.opened_at.isoformat() if row.opened_at else None,
            "closed_at": row.closed_at.isoformat() if row.closed_at else None,
            "summary": _short(row.description, 320),
        }
        for row in case_rows
    ]
    return {
        "mode": "theme" if themes else "window",
        "themes": themes,
        "searched_fields": ["title", "rule_name", "description", "narrative", "case title", "case description"],
        "match_count": total,
        "shown": len(shown),
        "truncated": total > len(shown),
        "clusters": _clusters(alerts),
        "alerts": shown,
        "cases": cases,
        "instruction": (
            "These rows are the completed investigation for this request. "
            "Write the report from them. Classify each cluster using status and "
            "disposition already present. Do not ask the reader to rerun this search."
        ),
    }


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
    message: str = "",
) -> dict[str, Any]:
    """Live digest + theme evidence + optional funnel snapshot for Copilot reports."""
    end = now or datetime.now(UTC)
    hours = _window_hours(kind, message)
    start = end - timedelta(hours=hours)
    digest = await build_report_digest(db, tenant_id, kind, now=end, message=message)
    payload: dict[str, Any] = {
        "report_kind": kind,
        "window_days": hours // 24,
        "digest": digest_for_llm(digest),
        "assistant_mode": "soc_reporting",
    }
    try:
        payload["evidence"] = await build_theme_evidence(
            db, tenant_id, start=start, end=end, message=message
        )
    except Exception:  # noqa: BLE001 — digest still grounds the report
        logger.warning(
            "copilot.evidence_grounding_failed tenant_id=%s",
            str(tenant_id).replace("\r", "").replace("\n", " ")[:64],
            exc_info=True,
        )
    try:
        from app.services.agentic_funnel import funnel_board

        board = await funnel_board(
            db, tenant_id=tenant_id, hours=hours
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
    "build_theme_evidence",
    "detect_investigation_themes",
    "detect_report_kind",
    "digest_for_llm",
    "requested_window_days",
]
