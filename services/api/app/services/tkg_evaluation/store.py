"""Case-evidence reads shared by the evaluator and the manual sync path.

Both flows need the same three things — the case row, its alerts (minus the
analyst's exclusions) and the saved alert scope — so they live here instead of
being imported from one caller by the other.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Literal
from uuid import UUID

from sqlalchemy import text

DeliveryScope = Literal["canonical", "all"]


async def load_case(db: Any, case_id: UUID, tenant_id: UUID) -> Mapping[str, Any]:
    """The case row the evaluation is scoped to (``{}`` when it does not exist)."""

    row = (
        await db.execute(
            text("SELECT id, title, severity, status, alert_ids FROM aisoc_cases WHERE id = :id AND tenant_id = :tenant_id").bindparams(
                id=case_id, tenant_id=tenant_id
            )
        )
    ).fetchone()
    if not row:
        return {}
    return {
        "id": row.id,
        "title": row.title,
        "severity": row.severity,
        "status": row.status,
        "alert_ids": row.alert_ids or [],
    }


async def load_alerts(
    db: Any,
    tenant_id: UUID,
    case_id: UUID,
    alert_ids: list[str],
    excluded: set[str],
    *,
    delivery_scope: DeliveryScope = "canonical",
) -> list[Mapping[str, Any]]:
    """Load case evidence for TKG delivery with a canonical-first scope.

    ``canonical`` is the default: only canonical winners contribute evidence.
    ``all`` is an explicit operator choice that additionally includes deduplicated
    witnesses whose canonical root is owned by the same case.
    """

    if delivery_scope not in {"canonical", "all"}:
        raise ValueError("unsupported TKG delivery scope")
    cached = {value for value in alert_ids if value not in excluded}
    if not cached and not case_id:
        return []

    rows = (
        await db.execute(
            text(
                "SELECT a.id, a.title, a.severity, a.event_time, a.rule_name, a.mitre_techniques, "
                "       a.llm_payload, a.connector_id, a.connector_type, a.raw_event, a.rule_id, "
                "       a.source_event_ids, a.ocsf_class_uid, a.funnel_stage, a.correlation_state, "
                "       a.occurrence_count, a.case_id, a.canonical_alert_id, "
                "       canonical.case_id AS canonical_case_id "
                "FROM alerts a "
                "LEFT JOIN alerts canonical "
                "  ON canonical.tenant_id = a.tenant_id "
                " AND canonical.id = a.canonical_alert_id "
                "WHERE a.tenant_id = :tenant_id "
                "  AND (a.case_id = :case_id OR a.id::text = ANY(:cached) "
                "       OR (:delivery_scope = 'all' AND canonical.id IS NOT NULL "
                "           AND (canonical.case_id = :case_id OR canonical.id::text = ANY(:cached))))"
            ).bindparams(
                tenant_id=tenant_id,
                case_id=case_id,
                cached=sorted(cached) or [""],
                delivery_scope=delivery_scope,
            )
        )
    ).all()

    alerts: list[Mapping[str, Any]] = []
    for row in rows:
        alert_id = str(row.id)
        if alert_id in excluded:
            continue
        canonical_alert_id = getattr(row, "canonical_alert_id", None)
        is_canonical = canonical_alert_id is None and str(row.funnel_stage or "") != "deduplicated"
        if delivery_scope == "canonical" and not is_canonical:
            continue
        owned_by_case = row.case_id == case_id
        unowned_cached = row.case_id is None and alert_id in cached
        canonical_owned_by_case = getattr(row, "canonical_case_id", None) == case_id
        canonical_cached = canonical_alert_id is not None and str(canonical_alert_id) in cached
        if owned_by_case or unowned_cached or (delivery_scope == "all" and (canonical_owned_by_case or canonical_cached)):
            alerts.append(dict(row._mapping))

    return alerts


async def load_case_scope(db: Any, case_id: UUID, tenant_id: UUID) -> tuple[list[str], list[str]]:
    """``(excluded_alert_ids, filters)`` saved for the case (empty when none)."""

    row = (
        await db.execute(
            text("SELECT excluded_alert_ids, filters FROM case_alert_scopes WHERE case_id = :id AND tenant_id = :tenant_id").bindparams(
                id=case_id, tenant_id=tenant_id
            )
        )
    ).fetchone()
    if not row:
        return [], []
    return [str(value) for value in (row.excluded_alert_ids or [])], [str(value) for value in (row.filters or [])]
