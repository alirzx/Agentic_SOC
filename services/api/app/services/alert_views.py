"""Alerts work-queue views: filter engine, facets and row context.

This module backs the redesigned ``/alerts`` page. Everything here works on the
existing ``alerts`` schema (no migrations): host/user/artifact context and
``resolved_by_type`` are derived at read time from ``llm_payload`` and the
existing tags. System views are static definitions whose counts are computed
with the exact same filter engine as the list query, so a view badge always
equals the list total.
"""

from __future__ import annotations

import ipaddress
import re
import uuid
from dataclasses import dataclass, field, replace
from typing import Any

from sqlalchemy import (
    String,
    and_,
    bindparam,
    case,
    cast,
    false,
    func,
    not_,
    or_,
    select,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alert import Alert
from app.models.case import Case
from app.services.funnel_stages import DEDUPLICATED, FUNNEL_STAGES

RESOLVED_STATUSES = ("resolved", "closed", "false_positive", "fp")

SEVERITY_WEIGHT = {
    "critical": 95,
    "high": 75,
    "medium": 50,
    "low": 30,
    "info": 10,
}

# System saved views. Filter keys use the same names as the list endpoint.
SYSTEM_VIEWS: list[dict[str, Any]] = [
    {
        "id": "needs_attention",
        "group": "work",
        "filter": {
            "case": "none",
            "stages": ["triaged", "investigating"],
            "statuses": ["new", "in_progress"],
            "duplicates": "hide",
        },
    },
    {
        "id": "high_crit_uncased",
        "group": "work",
        "filter": {
            "case": "none",
            "stages": ["triaged", "investigating"],
            "statuses": ["new", "in_progress"],
            "severities": ["high", "critical"],
            "duplicates": "hide",
        },
    },
    {
        "id": "risk_signals",
        "group": "work",
        "filter": {"signal": "only", "duplicates": "hide"},
    },
    {
        "id": "bursts",
        "group": "work",
        "filter": {"duplicates": "has"},
    },
    {
        "id": "in_cases",
        "group": "work",
        "filter": {"case": "in", "duplicates": "hide"},
    },
    {
        "id": "ai_closed_review",
        "group": "audit",
        "filter": {
            "resolved_by": ["ai"],
            "confidence": ["low", "medium"],
            "duplicates": "hide",
        },
    },
    {
        "id": "low_conf_benign",
        "group": "audit",
        "filter": {
            "resolved_by": ["ai"],
            "disposition": ["likely_benign"],
            "confidence": ["low"],
            "duplicates": "hide",
        },
    },
    {
        "id": "high_risk_tactics_ai_closed",
        "group": "audit",
        "filter": {
            "resolved_by": ["ai"],
            "mitre_tactic": [
                "credential-access",
                "command-and-control",
                "lateral-movement",
                "exfiltration",
            ],
            "duplicates": "hide",
        },
    },
    {
        "id": "duplicates",
        "group": "audit",
        "filter": {"duplicates": "only"},
    },
    {
        "id": "suppressed",
        "group": "audit",
        "filter": {"stages": ["suppressed"], "duplicates": "hide"},
    },
    {
        # Sum of every alert the AI closed/suppressed (any confidence).
        # Hidden from the view chips; drives the "Closed by AI" card.
        "id": "closed_by_ai",
        "group": "audit",
        "filter": {"resolved_by": ["ai"], "duplicates": "hide"},
    },
]

RESOLVED_BY_TYPES = ("human", "ai", "system", "rule")
CONFIDENCE_LABELS = ("low", "medium", "high")
DUPLICATES_MODES = ("hide", "only", "has")


@dataclass
class AlertQuery:
    tenant_id: uuid.UUID
    user_id: uuid.UUID | None = None
    severity: str | None = None
    status: str | None = None
    category: str | None = None
    assigned_to_me: bool = False
    search: str | None = None
    min_confidence: int | None = None
    confidence_label: str | None = None
    funnel_stage: str | None = None
    disposition: str | None = None
    case_state: str | None = None
    rule_names: list[str] | None = None
    connector_ids: list[uuid.UUID] | None = None
    stages: list[str] | None = None
    statuses: list[str] | None = None
    severities: list[str] | None = None
    dispositions: list[str] | None = None
    confidence: list[str] | None = None
    resolved_by: list[str] | None = None
    rule: list[str] | None = None
    mitre_technique: list[str] | None = None
    mitre_tactic: list[str] | None = None
    expanded_tactics: set[str] | None = None
    host: str | None = None
    user: str | None = None
    tag: list[str] | None = None
    assigned_to: str | None = None
    signal: str | None = None
    case: str | None = None
    duplicates: str | None = None
    group: str | None = None
    sort: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


# ─── JSON helpers ─────────────────────────────────────────────────────────────


def _af(key: str):
    """``llm_payload -> 'alert_fields' ->> key`` as text."""
    return Alert.llm_payload.op("->")("alert_fields").op("->>")(key)


def _lp(key: str):
    """Top-level ``llm_payload ->> key`` as text (risk fields live here)."""
    return Alert.llm_payload.op("->>")(key)


def _json_empty():
    return cast([], JSONB)


def _tags_value():
    return func.coalesce(Alert.tags, _json_empty())


def _has_tag(tag: str):
    return _tags_value().op("@>")(cast([tag], JSONB))


def _has_json_item(value: str):
    return func.coalesce(Alert.mitre_techniques, _json_empty()).op("@>")(
        cast([value], JSONB)
    )


def derived_host_expr():
    """Short lower-case host derived from populated columns or llm_payload.

    Keep this aligned with Python ``_short_host`` / identity ``_norm_host``:

    * IP addresses are returned whole and NEVER split on "." like an FQDN
      (splitting turned ``10.0.76.64`` into ``10``).
    * GUIDs are treated as non-hosts (Okta correlation UUIDs in ``dest``).
    * Risk-Based Alerting ``risk_object`` / ``risk_object_type`` live at the
      top level of ``llm_payload`` (``_lp``), not in alert_fields; system
      risk objects supply the host.

    See docs/plans/REPORT-20261220-alerts-grouping-dedupe-fa.md.
    """
    affected = func.nullif(Alert.affected_hosts.op("->>")(0), "")
    risk_type = func.lower(
        func.coalesce(_af("risk_object_type"), _lp("risk_object_type"), "")
    )
    risk_system = case(
        (
            risk_type == "system",
            func.coalesce(_af("risk_object"), _lp("risk_object")),
        ),
        else_=None,
    )
    raw = func.coalesce(
        affected,
        risk_system,
        _af("dest"),
        _af("src"),
        _af("dvc"),
        _af("host"),
        _af("Computer"),
        _af("computer"),
        _af("hostname"),
        _af("device"),
    )
    raw_l = func.lower(raw)
    is_ip = or_(
        raw_l.op("~")(r"^[0-9]{1,3}(\.[0-9]{1,3}){3}$"),
        raw_l.op("~")(r"^[0-9a-f]*:[0-9a-f:]+$"),
    )
    is_guid = raw_l.op("~")(
        r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    )
    # Order matters: GUID -> NULL, IP -> whole value, FQDN -> first label.
    # Moving the split_part branch before is_ip truncates IPv4 addresses.
    short = case(
        (is_guid, None),
        (is_ip, raw_l),
        else_=func.split_part(raw_l, ".", 1),
    )
    return func.nullif(func.nullif(short, ""), "unknown")


def derived_user_expr():
    """User derived from populated columns or llm_payload alert_fields."""
    affected = func.nullif(Alert.affected_users.op("->>")(0), "")
    risk_type = func.lower(
        func.coalesce(_af("risk_object_type"), _lp("risk_object_type"), "")
    )
    risk_user = case(
        (
            risk_type == "user",
            func.coalesce(_af("risk_object"), _lp("risk_object")),
        ),
        else_=None,
    )
    raw = func.coalesce(
        affected,
        _af("user"),
        _af("src_user"),
        _af("User"),
        _af("username"),
        _af("target_user"),
        risk_user,
    )
    return func.nullif(func.lower(raw), "")


def _signal_clause():
    return or_(
        func.coalesce(Alert.rule_name, "").ilike("Risk -%"),
        func.coalesce(Alert.title, "").ilike("Risk -%"),
    )


def _resolved_by_clause(kind: str):
    resolved = or_(
        Alert.status.in_(RESOLVED_STATUSES),
        Alert.funnel_stage == "suppressed",
    )
    human_tag = _has_tag("resolved_by:human")
    if kind == "ai":
        return and_(resolved, not_(human_tag))
    if kind == "human":
        return and_(resolved, human_tag)
    if kind in ("system", "rule"):
        return and_(resolved, _has_tag(f"resolved_by:{kind}"))
    return false()


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _combine(*values: Any) -> list[str]:
    out: list[str] = []
    for value in values:
        if value is None:
            continue
        if isinstance(value, (list, tuple, set)):
            items = [str(v).strip() for v in value if str(v).strip()]
        else:
            s = str(value).strip()
            items = [s] if s else []
        for item in items:
            if item not in out:
                out.append(item)
    return out


def _tactic_fallback_names(tactics: list[str]) -> list[str]:
    out: list[str] = []
    for value in tactics:
        v = value.strip().lower()
        if not v:
            continue
        title = " ".join(part.capitalize() for part in v.replace("_", "-").split("-"))
        out.extend([value.strip(), title])
    return list(dict.fromkeys(out))


# ─── Filter engine ────────────────────────────────────────────────────────────


def build_alert_filters(q: AlertQuery, *, skip: frozenset[str] = frozenset()) -> list[Any]:
    """Build tenant-scoped SQLAlchemy clauses for one alert query."""
    filters: list[Any] = [Alert.tenant_id == q.tenant_id]

    if "severity" not in skip:
        sevs = _combine(q.severity, q.severities)
        if sevs:
            filters.append(Alert.severity.in_(sevs))

    if "status" not in skip:
        sts = _combine(q.status, q.statuses)
        if sts:
            filters.append(Alert.status.in_(sts))

    if "category" not in skip and q.category:
        filters.append(Alert.category == q.category)

    if q.assigned_to_me:
        if q.user_id is None:
            filters.append(false())
        else:
            filters.append(Alert.assigned_to_id == q.user_id)

    if "assigned_to" not in skip and q.assigned_to:
        target = q.assigned_to.strip().lower()
        if target == "me":
            filters.append(Alert.assigned_to_id == q.user_id if q.user_id else false())
        elif target in ("none", "unassigned"):
            filters.append(Alert.assigned_to_id.is_(None))
        elif target == "any":
            pass
        else:
            try:
                filters.append(Alert.assigned_to_id == uuid.UUID(target))
            except ValueError:
                filters.append(false())

    if "search" not in skip and q.search:
        needle = q.search.strip()
        if needle:
            escaped = f"%{_escape_like(needle)}%"
            host_expr = derived_host_expr()
            user_expr = derived_user_expr()
            filters.append(
                or_(
                    Alert.title.ilike(escaped, escape="\\"),
                    Alert.rule_name.ilike(escaped, escape="\\"),
                    cast(Alert.llm_payload, String).ilike(escaped, escape="\\"),
                    host_expr.ilike(escaped, escape="\\"),
                    user_expr.ilike(escaped, escape="\\"),
                    cast(Alert.mitre_techniques, String).ilike(escaped, escape="\\"),
                    cast(Alert.mitre_tactics, String).ilike(escaped, escape="\\"),
                )
            )

    if q.min_confidence is not None:
        filters.append(Alert.confidence >= q.min_confidence)

    if "confidence" not in skip:
        labels: list[str] = []
        if q.confidence_label:
            labels.append(q.confidence_label)
        for label in _combine(q.confidence):
            if label not in labels:
                labels.append(label)
        if labels:
            invalid = [label for label in labels if label not in CONFIDENCE_LABELS]
            if invalid:
                raise ValueError(
                    "confidence must be one of: high, medium, low"
                )
            filters.append(Alert.confidence_label.in_(labels))

    # ── Stage + duplicates / group ──────────────────────────────────────────
    explicit_stages = _combine(q.funnel_stage, q.stages)
    if "stage" not in skip and explicit_stages:
        filters.append(Alert.funnel_stage.in_(explicit_stages))
    elif "stage" in skip and explicit_stages:
        # Skipping the stage filter ignores the selected stages entirely.
        explicit_stages = []

    group_active = False
    if "group" not in skip and q.group:
        try:
            group_id = uuid.UUID(str(q.group))
            filters.append(Alert.canonical_alert_id == group_id)
            group_active = True
        except (ValueError, AttributeError):
            filters.append(false())
            group_active = True

    dup_mode = None if ("duplicates" in skip or group_active) else q.duplicates
    if dup_mode == "only":
        filters.append(Alert.canonical_alert_id.is_not(None))
    elif dup_mode == "has":
        filters.append(Alert.canonical_alert_id.is_(None))
        filters.append(func.coalesce(Alert.occurrence_count, 1) > 1)
    elif dup_mode == "hide":
        filters.append(Alert.canonical_alert_id.is_(None))

    if "stage" not in skip:
        if not explicit_stages and dup_mode != "only" and not group_active:
            filters.append(Alert.funnel_stage.is_distinct_from(DEDUPLICATED))
    elif "duplicates" not in skip:
        # Facet queries that ignore the stage filter still hide deduplicated
        # losers unless the caller explicitly asks for duplicates.
        if q.duplicates != "only" and not q.group:
            filters.append(Alert.funnel_stage.is_distinct_from(DEDUPLICATED))

    # ── Case ────────────────────────────────────────────────────────────────
    if "case" not in skip:
        if q.case_state == "uncased":
            filters.extend(
                (
                    Alert.case_id.is_(None),
                    Alert.canonical_alert_id.is_(None),
                    Alert.funnel_stage.is_distinct_from(DEDUPLICATED),
                )
            )
        if q.case:
            case_value = q.case.strip()
            if case_value == "none":
                filters.append(Alert.case_id.is_(None))
            elif case_value == "in":
                filters.append(Alert.case_id.is_not(None))
            elif case_value.startswith("id:"):
                try:
                    filters.append(
                        Alert.case_id == uuid.UUID(case_value.split(":", 1)[1].strip())
                    )
                except ValueError:
                    filters.append(false())
            elif case_value not in ("any", ""):
                try:
                    filters.append(Alert.case_id == uuid.UUID(case_value))
                except ValueError:
                    filters.append(false())

    # ── Disposition ─────────────────────────────────────────────────────────
    if "disposition" not in skip:
        disp_values = _combine(q.disposition, q.dispositions)
        if disp_values:
            waiting_requested = any(v.lower() == "waiting" for v in disp_values)
            others = [
                v.strip().lower() for v in disp_values if v.lower() != "waiting"
            ]
            clauses = []
            if waiting_requested:
                clauses.append(
                    or_(
                        Alert.disposition.is_(None),
                        func.btrim(Alert.disposition) == "",
                    )
                )
            if others:
                clauses.append(Alert.disposition.in_(others))
            filters.append(or_(*clauses) if len(clauses) > 1 else clauses[0])

    if "rules" not in skip:
        selected_rules = _combine(q.rule_names, q.rule)
        if selected_rules:
            filters.append(Alert.rule_name.in_(selected_rules))

    if "connector_ids" not in skip and q.connector_ids:
        filters.append(Alert.connector_id.in_(list(q.connector_ids)))

    # ── Resolved by ─────────────────────────────────────────────────────────
    if "resolved_by" not in skip:
        kinds = _combine(q.resolved_by)
        if kinds:
            clauses = [_resolved_by_clause(k) for k in kinds]
            filters.append(or_(*clauses) if len(clauses) > 1 else clauses[0])

    # ── MITRE techniques / tactics ──────────────────────────────────────────
    technique_clauses: list[Any] = []
    tactic_clauses: list[Any] = []
    if "technique" not in skip:
        technique_ids = [
            t.strip().upper() for t in _combine(q.mitre_technique) if t.strip()
        ]
        if technique_ids:
            technique_clauses.append(
                or_(*[_has_json_item(tid) for tid in technique_ids])
            )
    if "tactic" not in skip and q.mitre_tactic:
        expanded = {t.strip().upper() for t in (q.expanded_tactics or set()) if t}
        if expanded:
            tactic_clauses.append(
                or_(*[_has_json_item(tid) for tid in sorted(expanded)])
            )
        else:
            names = _tactic_fallback_names(_combine(q.mitre_tactic))
            if names:
                tactic_clauses.append(
                    or_(
                        *[
                            func.coalesce(Alert.mitre_tactics, _json_empty()).op(
                                "@>"
                            )(cast([name], JSONB))
                            for name in names
                        ]
                    )
                )
    if technique_clauses and tactic_clauses:
        filters.append(or_(*technique_clauses, *tactic_clauses))
    elif technique_clauses or tactic_clauses:
        filters.extend(technique_clauses or tactic_clauses)

    # ── Host / user / tags / signal ─────────────────────────────────────────
    if "host" not in skip and q.host and q.host.strip():
        value = q.host.strip().lower()
        escaped = f"%{_escape_like(value)}%"
        filters.append(derived_host_expr().ilike(escaped, escape="\\"))

    if "user" not in skip and q.user and q.user.strip():
        value = q.user.strip().lower()
        escaped = f"%{_escape_like(value)}%"
        filters.append(derived_user_expr().ilike(escaped, escape="\\"))

    if "tag" not in skip:
        tags = _combine(q.tag)
        if tags:
            filters.append(or_(*[_has_tag(tag) for tag in tags]))

    if "signal" not in skip and q.signal:
        if q.signal == "only":
            filters.append(_signal_clause())
        elif q.signal == "exclude":
            filters.append(not_(_signal_clause()))

    return filters


def order_clauses(q: AlertQuery) -> list[Any]:
    sort = (q.sort or "time").lower()
    if sort == "severity":
        sev_weight = case(
            (Alert.severity == "critical", 95),
            (Alert.severity == "high", 75),
            (Alert.severity == "medium", 50),
            (Alert.severity == "low", 30),
            else_=10,
        )
        return [sev_weight.desc(), Alert.created_at.desc()]
    if sort == "priority":
        sev_weight = case(
            (Alert.severity == "critical", 95),
            (Alert.severity == "high", 75),
            (Alert.severity == "medium", 50),
            (Alert.severity == "low", 30),
            else_=10,
        )
        conf = func.coalesce(Alert.confidence, 50)
        benign = Alert.disposition.in_(
            ("likely_benign", "benign", "false_positive")
        )
        likelihood = case(
            (benign, 1.0 - (conf / 100.0)),
            else_=1.0,
        )
        closed = case(
            (
                or_(
                    Alert.status.in_(RESOLVED_STATUSES),
                    Alert.funnel_stage == "suppressed",
                ),
                0.1,
            ),
            else_=1.0,
        )
        priority_expr = sev_weight * likelihood * closed
        # Risk signals are summaries, not evidence: list them after evidence
        # alerts in the priority order used by the work views.
        signal_rank = case((_signal_clause(), 1), else_=0)
        return [signal_rank.asc(), priority_expr.desc(), Alert.created_at.desc()]
    return [Alert.created_at.desc()]


# ─── Catalog helpers ──────────────────────────────────────────────────────────


async def resolve_tactics_to_techniques(
    db: AsyncSession, tactics: list[str]
) -> set[str]:
    values = [t.strip().lower() for t in _combine(tactics)]
    if not values:
        return set()
    variants: list[str] = []
    for v in values:
        variants.extend([v, v.replace("-", " "), v.replace(" ", "-")])
    variants = list(dict.fromkeys(variants))
    try:
        rows = (
            await db.execute(
                text(
                    """
                    SELECT DISTINCT mt.technique_id
                    FROM mitre_technique_tactics mt
                    JOIN mitre_tactics ta
                      ON ta.catalog_version = mt.catalog_version
                     AND ta.domain = mt.domain
                     AND ta.external_id = mt.tactic_id
                    WHERE mt.catalog_version = (
                        SELECT catalog_version FROM mitre_catalog_versions
                        WHERE is_active = TRUE
                        ORDER BY created_at DESC LIMIT 1
                    )
                    AND mt.domain = 'enterprise-attack'
                    AND (
                        lower(ta.shortname) = ANY(:variants)
                        OR lower(ta.external_id) = ANY(:variants)
                        OR lower(ta.name) = ANY(:variants)
                        OR lower(replace(ta.name, ' ', '-')) = ANY(:variants)
                    )
                    """
                ).bindparams(
                    bindparam("variants", value=variants, type_=ARRAY(String))
                )
            )
        ).all()
        return {str(row[0]).upper() for row in rows if row and row[0]}
    except Exception:  # noqa: BLE001 — catalog unavailable: fallback clause handles it
        return set()


async def technique_names_for_ids(
    db: AsyncSession, ids: list[str]
) -> dict[str, str]:
    clean = [i.strip().upper() for i in ids if i and i.strip()]
    if not clean:
        return {}
    try:
        rows = (
            await db.execute(
                text(
                    """
                    SELECT external_id, name
                    FROM mitre_techniques
                    WHERE catalog_version = (
                        SELECT catalog_version FROM mitre_catalog_versions
                        WHERE is_active = TRUE
                        ORDER BY created_at DESC LIMIT 1
                    )
                    AND upper(external_id) = ANY(:ids)
                    ORDER BY CASE domain WHEN 'enterprise-attack' THEN 1 ELSE 2 END
                    """
                ).bindparams(bindparam("ids", value=clean, type_=ARRAY(String)))
            )
        ).all()
        out: dict[str, str] = {}
        for row in rows:
            if not row:
                continue
            key = str(row[0]).upper()
            if key and key not in out and row[1]:
                out[key] = str(row[1])
        return out
    except Exception:  # noqa: BLE001
        return {}


async def list_tactic_catalog(db: AsyncSession) -> list[dict[str, Any]]:
    try:
        rows = (
            await db.execute(
                text(
                    """
                    SELECT external_id, name, shortname
                    FROM mitre_tactics
                    WHERE catalog_version = (
                        SELECT catalog_version FROM mitre_catalog_versions
                        WHERE is_active = TRUE
                        ORDER BY created_at DESC LIMIT 1
                    )
                    AND domain = 'enterprise-attack'
                    """
                )
            )
        ).mappings().all()
        return [dict(row) for row in rows]
    except Exception:  # noqa: BLE001
        return []


# ─── Row context / verdict helpers ─────────────────────────────────────────────


def _llm_payload_dict(alert: Any) -> dict[str, Any]:
    payload = getattr(alert, "llm_payload", None)
    return payload if isinstance(payload, dict) else {}


def _alert_fields(alert: Any) -> dict[str, Any]:
    payload = getattr(alert, "llm_payload", None)
    if isinstance(payload, dict):
        fields = payload.get("alert_fields")
        if isinstance(fields, dict):
            return fields
    return {}


def _risk_fields(alert: Any) -> dict[str, Any]:
    """Risk-based alerting metadata (object, score, rule count).

    Splunk/RBA stores ``risk_object`` / ``risk_score`` at the top level of
    ``llm_payload`` while the contributing rule names sit in
    ``alert_fields.orig_source``. None of these columns exist on ``alerts``.
    """
    lp = _llm_payload_dict(alert)
    fields = _alert_fields(alert)
    risk_type = _first_text(lp, ("risk_object_type", "entity_type")) or _first_text(
        fields, ("risk_object_type", "entity_type")
    )
    risk_object = _first_text(lp, ("risk_object", "entity")) or _first_text(
        fields, ("risk_object", "entity")
    )
    raw_score = lp.get("risk_score")
    if raw_score is None or str(raw_score).strip() == "":
        raw_score = fields.get("risk_score")
    risk_score: int | float | None = None
    if raw_score is not None and str(raw_score).strip() != "":
        try:
            numeric = float(raw_score)
            risk_score = int(numeric) if numeric.is_integer() else round(numeric, 1)
        except (TypeError, ValueError):
            risk_score = None
    rule_count: int | None = None
    source_count = fields.get("source_count")
    if source_count is not None:
        try:
            rule_count = int(source_count)
        except (TypeError, ValueError):
            rule_count = None
    if rule_count is None:
        orig_source = fields.get("orig_source")
        if isinstance(orig_source, (list, tuple)):
            rule_count = len([item for item in orig_source if item])
    return {
        "risk_object": risk_object,
        "risk_object_type": risk_type.lower() if risk_type else None,
        "risk_score": risk_score,
        "rule_count": rule_count,
    }


def _first_text(fields: dict[str, Any], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        value = fields.get(key)
        if isinstance(value, (list, tuple)):
            value = value[0] if value else None
        if value is None:
            continue
        text_value = str(value).strip()
        if text_value and text_value.lower() not in ("unknown", "none", "-", "null"):
            return text_value
    return None


_GUID_RE = re.compile(
    r"^\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?$",
    re.IGNORECASE,
)


def _is_ip(value: str | None) -> bool:
    if not value:
        return False
    text = str(value).strip().strip("[]")
    if "/" in text:
        text = text.split("/", 1)[0]
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _is_guid(value: str | None) -> bool:
    return bool(value and _GUID_RE.match(str(value).strip()))


def _first_ip(fields: dict[str, Any], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        value = fields.get(key)
        values = value if isinstance(value, (list, tuple)) else [value]
        for item in values:
            if item is None:
                continue
            text_value = str(item).strip()
            if _is_ip(text_value):
                return text_value
    return None


def _short_host(value: str | None) -> str | None:
    if not value:
        return None
    raw = str(value).strip().strip("[]")
    if not raw or raw.lower() in ("unknown", "none") or _is_guid(raw):
        return None
    # IP addresses are already canonical; never split them like FQDNs.
    # GUID rejection is intentional (Okta Multiple Users puts a UUID in dest).
    # Keep aligned with services/api/app/services/dedup/alert_identity.py::_norm_host
    # and derived_host_expr(); see REPORT-20261220-alerts-grouping-dedupe-fa.md.
    if _is_ip(raw):
        return raw.lower()
    short = raw.lower().rstrip(".").split(".", 1)[0]
    if not short or short in ("unknown", "none"):
        return None
    return short


def _alert_host(alert: Any) -> str | None:
    hosts = getattr(alert, "affected_hosts", None) or []
    if isinstance(hosts, list) and hosts:
        host = _short_host(str(hosts[0]))
        if host:
            return host
    risk = _risk_fields(alert)
    if risk.get("risk_object_type") == "system" and risk.get("risk_object"):
        host = _short_host(str(risk["risk_object"]))
        if host:
            return host
    fields = _alert_fields(alert)
    if _is_identity_alert(alert):
        return None
    keys = ["dest", "src", "dvc", "host", "Computer", "computer", "hostname", "device"]
    for key in keys:
        host = _short_host(_first_text(fields, (key,)))
        if host:
            return host
    return None


def _alert_user(alert: Any) -> str | None:
    users = getattr(alert, "affected_users", None) or []
    if isinstance(users, list) and users:
        value = str(users[0]).strip().lower()
        if value:
            return value
    risk = _risk_fields(alert)
    if risk.get("risk_object_type") == "user" and risk.get("risk_object"):
        return str(risk["risk_object"]).strip().lower()
    fields = _alert_fields(alert)
    keys = [
        "user",
        "src_user",
        "User",
        "username",
        "target_user",
        "SubjectUserName",
        "TargetUserName",
        "AccountName",
        "account_name",
        "user_name",
        "user_id",
    ]
    value = _first_text(fields, tuple(keys))
    return value.lower() if value else None


def _is_identity_alert(alert: Any) -> bool:
    lp = _llm_payload_dict(alert)
    fields = _alert_fields(alert)
    domain = str(lp.get("security_domain") or "").strip().lower()
    if domain in {"identity", "cloud", "saas"}:
        return True
    return any(
        key in fields
        for key in ("app", "application", "app_name", "Country", "country", "City", "city")
    )


def _alert_src_ip(alert: Any) -> str | None:
    fields = _alert_fields(alert)
    return _first_ip(fields, ("src_ip", "src", "source_ip", "client_ip", "SourceIp"))


def _alert_identity_context(alert: Any) -> dict[str, str | None]:
    fields = _alert_fields(alert)
    app = _first_text(fields, ("app", "application", "target_app", "app_name"))
    country = _first_text(
        fields, ("Country", "country", "country_name", "location", "City", "city")
    )
    return {"src_ip": _alert_src_ip(alert), "app": app, "country": country}


def _alert_artifact(alert: Any) -> str | None:
    fields = _alert_fields(alert)
    cmd = _first_text(fields, ("command_line", "CommandLine", "cmd", "process_command_line"))
    if cmd:
        return cmd[:120]
    process = _first_text(fields, ("process_name", "Image", "ProcessName"))
    parent = _first_text(fields, ("parent_process_name", "ParentImage", "ParentProcessName"))
    if process and parent and parent.lower() != process.lower():
        return f"{parent} → {process}"[:120]
    if process:
        return process[:120]
    proc_path = _first_text(fields, ("process", "ProcessPath", "ImagePath"))
    if proc_path:
        return proc_path[:120]
    ip = _first_ip(fields, ("dest_ip", "dest", "dst_ip", "dst"))
    if ip:
        return ip[:120]
    url = _first_text(fields, ("url", "uri", "request_url", "dest_url"))
    if url:
        return url[:120]
    path = _first_text(fields, ("file_path", "FilePath", "path", "TargetFilename", "file_name"))
    if path:
        return path[:120]
    registry = _first_text(fields, ("registry_key", "RegistryKey", "reg_key"))
    if registry:
        return registry[:120]
    digest = _first_text(
        fields,
        ("process_hash", "hash", "md5", "sha256", "SHA256", "file_hash", "ImageSha256"),
    )
    if digest:
        return digest[:120]
    return None


def _technique_list(alert: Any) -> list[str]:
    raw = getattr(alert, "mitre_techniques", None) or []
    out: list[str] = []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict):
                value = item.get("technique_id") or item.get("id") or item.get("techniqueId")
            else:
                value = item
            if value:
                out.append(str(value).strip().upper())
    return out


def _tactic_list(alert: Any) -> list[str]:
    raw = getattr(alert, "mitre_tactics", None) or []
    if not isinstance(raw, list):
        return []
    return [str(item).strip() for item in raw if str(item).strip()]


def derive_context(
    alert: Any, technique_names: dict[str, str] | None = None
) -> dict[str, Any]:
    names = technique_names or {}
    techniques = _technique_list(alert)
    technique_id = techniques[0] if techniques else None
    tactics = _tactic_list(alert)
    risk = _risk_fields(alert)
    identity = _alert_identity_context(alert)
    return {
        "host": _alert_host(alert),
        "user": _alert_user(alert),
        "artifact": _alert_artifact(alert),
        "src_ip": identity["src_ip"],
        "app": identity["app"],
        "country": identity["country"],
        "technique_id": technique_id,
        "technique_name": names.get(technique_id) if technique_id else None,
        "technique_names": {tid: names.get(tid) for tid in techniques if names.get(tid)},
        "techniques": techniques[:3],
        "tactic": tactics[0] if tactics else None,
        "risk_object": risk.get("risk_object"),
        "risk_object_type": risk.get("risk_object_type"),
        "risk_score": risk.get("risk_score"),
        "rule_count": risk.get("rule_count"),
    }


def derive_resolved_by(alert: Any) -> str | None:
    status = str(getattr(alert, "status", "") or "").lower()
    stage = str(getattr(alert, "funnel_stage", "") or "").lower()
    if status not in RESOLVED_STATUSES and stage != "suppressed":
        return None
    tags = getattr(alert, "tags", None) or []
    tag_set = {str(t) for t in tags} if isinstance(tags, list) else set()
    for kind in ("human", "system", "rule"):
        if f"resolved_by:{kind}" in tag_set:
            return kind
    return "ai"


def _one_line_reason(alert: Any) -> str | None:
    rationale = getattr(alert, "confidence_rationale", None)
    if isinstance(rationale, list) and rationale:
        best: dict[str, Any] | None = None
        best_score = -1.0
        for item in rationale:
            if not isinstance(item, dict):
                continue
            try:
                score = abs(float(item.get("contribution", 0) or 0))
            except (TypeError, ValueError):
                score = 0.0
            if score > best_score:
                best_score = score
                best = item
        if best:
            factor = str(best.get("factor") or best.get("name") or "").lower()
            label = str(
                best.get("label")
                or best.get("factor")
                or best.get("name")
                or "factor"
            ).replace("_", " ")
            value = best.get("value")
            contribution = best.get("contribution")
            # A missing upstream risk score used to be stored as 0 with a
            # full negative contribution. Present it as unknown instead.
            if factor == "upstream_risk" or "risk score" in label.lower():
                missing = value is None or str(value).strip().lower() in (
                    "",
                    "0",
                    "0.0",
                    "0.00",
                    "not provided",
                    "unknown",
                    "none",
                    "null",
                )
                if not missing:
                    try:
                        missing = float(value) <= 0
                    except (TypeError, ValueError):
                        missing = False
                if missing:
                    return f"{label}: not provided (treated as unknown)"
            parts = [label]
            if value is not None:
                try:
                    parts[0] = f"{label} {float(value):g}"
                except (TypeError, ValueError):
                    parts[0] = f"{label} {value}"
            if contribution is not None:
                try:
                    parts.append(
                        f"outweighed severity ({float(contribution):+.2f})"
                    )
                except (TypeError, ValueError):
                    pass
            return " ".join(parts)
    summary = getattr(alert, "ai_summary", None)
    if isinstance(summary, str) and summary.strip():
        return summary.strip().split("\n", 1)[0][:160]
    return None


def derive_ai_verdict(alert: Any) -> dict[str, Any] | None:
    disposition = getattr(alert, "disposition", None)
    confidence = getattr(alert, "confidence", None)
    confidence_label = getattr(alert, "confidence_label", None)
    if disposition is None and confidence is None and confidence_label is None:
        return None
    return {
        "disposition": disposition,
        "confidence": confidence,
        "confidence_label": confidence_label,
        "one_line_reason": _one_line_reason(alert),
    }


# ─── Duplicate-group summary ──────────────────────────────────────────────────


def group_summary_from_members(
    total_count: int, members: list[dict[str, Any]]
) -> dict[str, Any]:
    """Short variety summary for one duplicate group (winner + loser payloads)."""
    process_counts: dict[str, int] = {}
    hash_counts: dict[str, int] = {}
    user_counts: dict[str, int] = {}
    for fields in members:
        proc = _first_text(fields, ("process_name", "Image", "ProcessName"))
        digest = _first_text(fields, ("process_hash", "hash", "md5", "sha256", "ImageSha256"))
        user = _first_text(fields, ("user", "src_user", "User", "username"))
        if proc:
            process_counts[proc] = process_counts.get(proc, 0) + 1
        if digest:
            hash_counts[digest] = hash_counts.get(digest, 0) + 1
        if user:
            user_counts[user] = user_counts.get(user, 0) + 1

    def _rare(counts: dict[str, int]) -> int:
        rare = 0
        for count in counts.values():
            if count <= 2 or (total_count and count / total_count <= 0.02):
                rare += count
        return rare

    rare_count = min(total_count, max(_rare(hash_counts), _rare(process_counts)))
    return {
        "count": total_count,
        "distinct_processes": len(process_counts),
        "distinct_hashes": len(hash_counts),
        "distinct_users": len(user_counts),
        "rare_count": rare_count,
    }


async def attach_dup_summaries(
    db: AsyncSession, tenant_id: uuid.UUID, alerts: list[Any]
) -> dict[uuid.UUID, dict[str, Any]]:
    winner_ids = [
        a.id
        for a in alerts
        if getattr(a, "canonical_alert_id", None) is None
        and int(getattr(a, "occurrence_count", 1) or 1) > 1
    ]
    if not winner_ids:
        return {}
    try:
        rows = (
            await db.execute(
                select(Alert.canonical_alert_id, Alert.llm_payload).where(
                    Alert.tenant_id == tenant_id,
                    Alert.canonical_alert_id.in_(winner_ids),
                )
            )
        ).all()
    except Exception:  # noqa: BLE001
        return {}
    members_by_group: dict[uuid.UUID, list[dict[str, Any]]] = {}
    for row in rows:
        canonical_id = row[0]
        payload = row[1] if isinstance(row[1], dict) else {}
        fields = payload.get("alert_fields") if isinstance(payload.get("alert_fields"), dict) else {}
        if canonical_id is not None:
            members_by_group.setdefault(canonical_id, []).append(fields)

    summaries: dict[uuid.UUID, dict[str, Any]] = {}
    winners_by_id = {a.id: a for a in alerts}
    for winner_id in winner_ids:
        winner = winners_by_id.get(winner_id)
        count = int(getattr(winner, "occurrence_count", 1) or 1)
        member_fields = list(members_by_group.get(winner_id, []))
        if winner is not None:
            member_fields.append(_alert_fields(winner))
        summaries[winner_id] = group_summary_from_members(count, member_fields)
    return summaries


# ─── Query from neutral view/filter dict ─────────────────────────────────────


async def prepare_query(db: AsyncSession, q: AlertQuery) -> AlertQuery:
    if q.mitre_tactic:
        expanded = await resolve_tactics_to_techniques(db, q.mitre_tactic)
        q = replace(q, expanded_tactics=expanded)
    return q


def query_from_filters(
    tenant_id: uuid.UUID, filters: dict[str, Any], user_id: uuid.UUID | None = None
) -> AlertQuery:
    allowed = {
        "severity",
        "status",
        "category",
        "assigned_to_me",
        "search",
        "min_confidence",
        "confidence_label",
        "funnel_stage",
        "disposition",
        "case_state",
        "rule_names",
        "stages",
        "statuses",
        "severities",
        "dispositions",
        "confidence",
        "resolved_by",
        "rule",
        "mitre_technique",
        "mitre_tactic",
        "host",
        "user",
        "tag",
        "assigned_to",
        "signal",
        "case",
        "duplicates",
        "group",
        "sort",
    }
    kwargs = {k: v for k, v in filters.items() if k in allowed and v is not None}
    return AlertQuery(tenant_id=tenant_id, user_id=user_id, **kwargs)


# ─── Views counts ─────────────────────────────────────────────────────────────


async def _count(db: AsyncSession, clauses: list[Any]) -> int:
    result = await db.execute(
        select(func.count()).select_from(Alert).where(and_(*clauses))
    )
    return int(result.scalar_one() or 0)


async def build_view_counts(
    db: AsyncSession, tenant_id: uuid.UUID, user_id: uuid.UUID | None
) -> dict[str, Any]:
    views: dict[str, int] = {}
    for definition in SYSTEM_VIEWS:
        q = await prepare_query(
            db, query_from_filters(tenant_id, definition["filter"], user_id)
        )
        views[definition["id"]] = await _count(db, build_alert_filters(q))

    # Header cards (explicit definitions from the review brief).
    critical_open_q = query_from_filters(
        tenant_id,
        {
            "severities": ["critical"],
            "statuses": ["new", "in_progress"],
            "duplicates": "hide",
        },
        user_id,
    )
    high_open_q = query_from_filters(
        tenant_id,
        {
            "severities": ["high"],
            "statuses": ["new", "in_progress"],
            "duplicates": "hide",
        },
        user_id,
    )
    visible_q = query_from_filters(
        tenant_id, {"duplicates": "hide"}, user_id
    )
    critical_q = query_from_filters(
        tenant_id, {"severities": ["critical"], "duplicates": "hide"}, user_id
    )
    high_q = query_from_filters(
        tenant_id, {"severities": ["high"], "duplicates": "hide"}, user_id
    )
    unresolved_q = query_from_filters(
        tenant_id, {"statuses": ["new", "in_progress"], "duplicates": "hide"}, user_id
    )

    cards = {
        "needs_attention": views.get("needs_attention", 0),
        "critical_open": await _count(db, build_alert_filters(critical_open_q)),
        "high_open": await _count(db, build_alert_filters(high_open_q)),
        "closed_by_ai_review": views.get("ai_closed_review", 0),
    }
    summary = {
        "needs_attention": views.get("needs_attention", 0),
        "in_cases": views.get("in_cases", 0),
        "closed_by_ai": views.get("closed_by_ai", 0),
        "duplicates_hidden": views.get("duplicates", 0),
        "total_visible": await _count(db, build_alert_filters(visible_q)),
        "critical_total": await _count(db, build_alert_filters(critical_q)),
        "high_total": await _count(db, build_alert_filters(high_q)),
        "unresolved": await _count(db, build_alert_filters(unresolved_q)),
    }
    return {"views": views, "cards": cards, "summary": summary}


# ─── Facets ───────────────────────────────────────────────────────────────────


def _facet_item(value: str, count: int, label: str | None = None) -> dict[str, Any]:
    return {"value": value, "label": label or value, "count": int(count)}


async def _group_facet(
    db: AsyncSession, column: Any, clauses: list[Any], *, limit: int = 100
) -> list[dict[str, Any]]:
    rows = (
        await db.execute(
            select(column, func.count(Alert.id))
            .where(and_(*clauses))
            .group_by(column)
            .order_by(func.count(Alert.id).desc(), column.asc())
            .limit(limit)
        )
    ).all()
    out: list[dict[str, Any]] = []
    for value, count in rows:
        if value is None:
            continue
        text_value = str(value)
        if not text_value.strip():
            continue
        out.append(_facet_item(text_value, int(count or 0)))
    return out


async def _json_array_facet(
    db: AsyncSession, column: Any, clauses: list[Any], *, limit: int = 100
) -> list[tuple[str, int]]:
    element = (
        func.jsonb_array_elements_text(func.coalesce(column, _json_empty()))
        .table_valued("value")
        .alias("elem")
    )
    rows = (
        await db.execute(
            select(element.c.value, func.count(Alert.id))
            .select_from(Alert)
            .select_from(element)
            .where(and_(*clauses))
            .group_by(element.c.value)
            .order_by(func.count(Alert.id).desc(), element.c.value.asc())
            .limit(limit)
        )
    ).all()
    out: list[tuple[str, int]] = []
    for value, count in rows:
        if value is None or not str(value).strip():
            continue
        out.append((str(value), int(count or 0)))
    return out


async def build_alert_facets(db: AsyncSession, q: AlertQuery) -> dict[str, Any]:
    q = await prepare_query(db, q)

    base = build_alert_filters(q)
    total = await _count(db, base)

    stage_clauses = build_alert_filters(q, skip=frozenset({"stage"}))
    status_clauses = build_alert_filters(q, skip=frozenset({"status"}))
    severity_clauses = build_alert_filters(q, skip=frozenset({"severity"}))
    disposition_clauses = build_alert_filters(q, skip=frozenset({"disposition"}))
    confidence_clauses = build_alert_filters(q, skip=frozenset({"confidence"}))
    resolved_by_clauses = build_alert_filters(q, skip=frozenset({"resolved_by"}))
    rule_clauses = build_alert_filters(q, skip=frozenset({"rules"}))
    host_clauses = build_alert_filters(q, skip=frozenset({"host"}))
    user_clauses = build_alert_filters(q, skip=frozenset({"user"}))
    case_clauses = build_alert_filters(q, skip=frozenset({"case"}))
    signal_clauses = build_alert_filters(q, skip=frozenset({"signal"}))
    tactic_clauses = build_alert_filters(q, skip=frozenset({"tactic"}))
    technique_clauses = build_alert_filters(q, skip=frozenset({"technique"}))
    dup_query = replace(q, duplicates=None, group=None)
    dup_skip = (
        frozenset({"duplicates", "group"})
        if (q.funnel_stage or q.stages)
        else frozenset({"stage", "duplicates", "group"})
    )
    dup_base_clauses = build_alert_filters(dup_query, skip=dup_skip)

    stage = await _group_facet(db, Alert.funnel_stage, stage_clauses, limit=32)
    status = await _group_facet(db, Alert.status, status_clauses, limit=32)
    severity = await _group_facet(db, Alert.severity, severity_clauses, limit=16)
    rules = await _group_facet(db, Alert.rule_name, rule_clauses, limit=50)

    disposition_rows = await _group_facet(
        db,
        func.coalesce(func.nullif(func.btrim(Alert.disposition), ""), "waiting"),
        disposition_clauses,
        limit=32,
    )
    confidence_rows = await _group_facet(
        db, Alert.confidence_label, confidence_clauses, limit=16
    )
    # Keep confidence bands in a stable order.
    confidence = sorted(
        confidence_rows,
        key=lambda item: (
            CONFIDENCE_LABELS.index(item["value"])
            if item["value"] in CONFIDENCE_LABELS
            else 99
        ),
    )

    resolved_by = []
    for kind in RESOLVED_BY_TYPES:
        count = await _count(
            db, [*resolved_by_clauses, _resolved_by_clause(kind)]
        )
        resolved_by.append(_facet_item(kind, count))

    case_counts = {
        "none": await _count(db, [*case_clauses, Alert.case_id.is_(None)]),
        "in": await _count(db, [*case_clauses, Alert.case_id.is_not(None)]),
    }

    hide_clauses = [
        *dup_base_clauses,
        Alert.canonical_alert_id.is_(None),
        Alert.funnel_stage.is_distinct_from(DEDUPLICATED),
    ]
    only_clauses = [*dup_base_clauses, Alert.canonical_alert_id.is_not(None)]
    has_clauses = [
        *dup_base_clauses,
        Alert.canonical_alert_id.is_(None),
        Alert.funnel_stage.is_distinct_from(DEDUPLICATED),
        func.coalesce(Alert.occurrence_count, 1) > 1,
    ]
    duplicates = {
        "hide": await _count(db, hide_clauses),
        "only": await _count(db, only_clauses),
        "has": await _count(db, has_clauses),
    }

    # Signal (Risk-Based Alerting summaries) filter counts. The signal filter
    # ignores its own predicate so both options stay visible in the popover.
    signal = {
        "only": await _count(db, [*signal_clauses, _signal_clause()]),
        "exclude": await _count(db, [*signal_clauses, not_(_signal_clause())]),
    }

    # ── MITRE ───────────────────────────────────────────────────────────────
    tactic_catalog = await list_tactic_catalog(db)
    tactic_by_name = {
        str(row.get("name") or "").strip().lower(): row for row in tactic_catalog
    }
    tactic_by_short = {
        str(row.get("shortname") or "").strip().lower(): row for row in tactic_catalog
    }
    tactic_by_id = {
        str(row.get("external_id") or "").strip().lower(): row for row in tactic_catalog
    }
    tactic_counts: dict[str, dict[str, Any]] = {}
    for raw_value, count in await _json_array_facet(
        db, Alert.mitre_tactics, tactic_clauses, limit=100
    ):
        raw_lower = raw_value.strip().lower()
        row = (
            tactic_by_name.get(raw_lower)
            or tactic_by_short.get(raw_lower)
            or tactic_by_id.get(raw_lower)
        )
        if row:
            key = str(row.get("shortname") or raw_value).strip().lower()
            label = str(row.get("name") or raw_value)
        else:
            key = raw_lower.replace(" ", "-")
            label = raw_value
        bucket = tactic_counts.setdefault(
            key, {"value": key, "label": label, "count": 0}
        )
        bucket["count"] += count
    tactics = sorted(
        tactic_counts.values(), key=lambda item: (-item["count"], item["label"])
    )

    technique_raw = await _json_array_facet(
        db, Alert.mitre_techniques, technique_clauses, limit=120
    )
    technique_ids = [normalize for normalize, _ in technique_raw]
    names = await technique_names_for_ids(db, technique_ids)
    techniques: list[dict[str, Any]] = []
    for raw_value, count in technique_raw:
        tid = raw_value.strip().upper()
        name = names.get(tid)
        label = f"{tid} · {name}" if name else f"{tid} (not in catalog)"
        techniques.append(_facet_item(tid, count, label))

    # ── Host / user ─────────────────────────────────────────────────────────
    host_expr = derived_host_expr()
    host_rows = (
        await db.execute(
            select(host_expr, func.count(Alert.id))
            .where(and_(*host_clauses, host_expr.is_not(None)))
            .group_by(host_expr)
            .order_by(func.count(Alert.id).desc(), host_expr.asc())
            .limit(50)
        )
    ).all()
    hosts = [
        _facet_item(str(value), int(count or 0))
        for value, count in host_rows
        if value
    ]

    user_expr = derived_user_expr()
    user_rows = (
        await db.execute(
            select(user_expr, func.count(Alert.id))
            .where(and_(*user_clauses, user_expr.is_not(None)))
            .group_by(user_expr)
            .order_by(func.count(Alert.id).desc(), user_expr.asc())
            .limit(50)
        )
    ).all()
    users = [
        _facet_item(str(value), int(count or 0))
        for value, count in user_rows
        if value
    ]

    # ── Cases picker ────────────────────────────────────────────────────────
    try:
        case_rows = (
            await db.execute(
                select(Case.id, Case.case_number, Case.title, func.count(Alert.id))
                .join(Alert, Alert.case_id == Case.id)
                .where(and_(*case_clauses, Case.tenant_id == q.tenant_id))
                .group_by(Case.id, Case.case_number, Case.title)
                .order_by(func.count(Alert.id).desc())
                .limit(20)
            )
        ).all()
        cases = [
            _facet_item(
                f"id:{case_id}",
                int(count or 0),
                f"{case_number or 'Case'} · {title or ''}".strip(),
            )
            for case_id, case_number, title, count in case_rows
        ]
    except Exception:  # noqa: BLE001
        cases = []

    return {
        "total": total,
        "stage": stage,
        "status": status,
        "severity": severity,
        "disposition": disposition_rows,
        "confidence": confidence,
        "resolved_by": resolved_by,
        "rules": rules,
        "tactics": tactics,
        "techniques": techniques,
        "hosts": hosts,
        "users": users,
        "cases": cases,
        "case": case_counts,
        "duplicates": duplicates,
        "signal": signal,
    }


def is_valid_stage(value: str) -> bool:
    return value in FUNNEL_STAGES
