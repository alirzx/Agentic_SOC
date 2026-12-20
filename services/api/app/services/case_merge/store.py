"""Shared database and rollup primitives for case merge/split operations."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.services.case_merge.errors import CaseOperationError

_CASE_COLUMNS = """
    id,
    tenant_id,
    case_number,
    title,
    description,
    severity,
    status,
    assignee,
    mitre_techniques,
    alert_ids,
    observable_graph,
    evidence_chain,
    compliance_frameworks,
    opened_at,
    triaged_at,
    resolved_at,
    closed_at,
    created_at,
    updated_at,
    created_by,
    tags,
    rules,
    creation_method,
    sla_due_at,
    merge_state,
    merged_into_case_id,
    merged_at,
    merged_by,
    split_from_case_id
"""

_CANONICAL_ALERT_COLUMNS = """
    id,
    tenant_id,
    case_id,
    title,
    severity,
    status,
    rule_name,
    rule_id,
    mitre_techniques,
    event_time,
    first_seen,
    last_seen,
    llm_payload,
    raw_event,
    source_event_ids,
    affected_hosts,
    affected_users,
    affected_ips,
    occurrence_count,
    canonical_alert_id,
    funnel_stage,
    attached_via
"""


def membership_revision(alert_ids: Iterable[str]) -> str:
    """Stable fingerprint for an expected canonical membership set."""

    normalized = sorted({str(value) for value in alert_ids})
    payload = "\n".join(normalized).encode("utf-8")
    return "sha256:" + hashlib.sha256(payload).hexdigest()


async def lock_cases(
    db: AsyncSession,
    tenant_id: UUID,
    case_ids: Iterable[UUID],
) -> dict[UUID, Mapping[str, Any]]:
    """Lock tenant-owned cases in UUID order to avoid cross-case deadlocks."""

    ids = sorted({str(case_id) for case_id in case_ids})
    if not ids:
        return {}
    rows = (
        await db.execute(
            text(
                f"SELECT {_CASE_COLUMNS} FROM aisoc_cases "
                "WHERE tenant_id = :tenant_id "
                "  AND id = ANY(CAST(:ids AS UUID[])) "
                "ORDER BY id FOR UPDATE"
            ).bindparams(tenant_id=tenant_id, ids=ids)
        )
    ).mappings().all()
    return {UUID(str(row["id"])): row for row in rows}


async def canonical_alert_rows(
    db: AsyncSession,
    tenant_id: UUID,
    case_id: UUID,
    *,
    lock: bool = True,
) -> list[Mapping[str, Any]]:
    """Return only canonical winners owned by one case, optionally locking them."""

    lock_sql = " FOR UPDATE OF a" if lock else ""
    rows = (
        await db.execute(
            text(
                f"SELECT {_CANONICAL_ALERT_COLUMNS} FROM alerts a "
                "WHERE a.tenant_id = :tenant_id "
                "  AND a.case_id = :case_id "
                "  AND a.canonical_alert_id IS NULL "
                "  AND a.funnel_stage IS DISTINCT FROM 'deduplicated' "
                f"ORDER BY a.event_time ASC NULLS LAST, a.id{lock_sql}"
            ).bindparams(tenant_id=tenant_id, case_id=case_id)
        )
    ).mappings().all()
    return list(rows)


async def canonical_alert_rows_for_cases(
    db: AsyncSession,
    tenant_id: UUID,
    case_ids: Iterable[UUID],
) -> list[Mapping[str, Any]]:
    """Load canonical alerts for many cases in one tenant-scoped query."""

    ids = sorted({str(case_id) for case_id in case_ids})
    if not ids:
        return []
    rows = (
        await db.execute(
            text(
                f"SELECT {_CANONICAL_ALERT_COLUMNS} FROM alerts a "
                "WHERE a.tenant_id = :tenant_id "
                "  AND a.case_id = ANY(CAST(:ids AS UUID[])) "
                "  AND a.canonical_alert_id IS NULL "
                "  AND a.funnel_stage IS DISTINCT FROM 'deduplicated' "
                "ORDER BY a.case_id, a.event_time ASC NULLS LAST, a.id"
            ).bindparams(tenant_id=tenant_id, ids=ids)
        )
    ).mappings().all()
    return list(rows)


async def assert_no_noncanonical_members(
    db: AsyncSession,
    tenant_id: UUID,
    case_id: UUID,
) -> None:
    """Reject a case whose denormalized owner currently includes dedup losers."""

    count = (
        await db.execute(
            text(
                "SELECT COUNT(*) FROM alerts "
                "WHERE tenant_id = :tenant_id "
                "  AND case_id = :case_id "
                "  AND (canonical_alert_id IS NOT NULL OR funnel_stage = 'deduplicated')"
            ).bindparams(tenant_id=tenant_id, case_id=case_id)
        )
    ).scalar_one()
    if int(count or 0):
        raise CaseOperationError(
            "non_canonical_members",
            f"case contains {int(count)} deduplicated alert member(s)",
            context={"count": int(count)},
        )


async def recompute_case_rollup(
    db: AsyncSession,
    tenant_id: UUID,
    case_id: UUID,
) -> tuple[list[str], int, int]:
    """Rebuild canonical membership, rule counts, and MITRE techniques from alerts."""

    rows = await canonical_alert_rows(db, tenant_id, case_id, lock=False)
    alert_ids = [str(row["id"]) for row in rows]
    occurrences = sum(max(1, int(row.get("occurrence_count") or 1)) for row in rows)
    rules = Counter(
        str(row["rule_name"])
        for row in rows
        if row.get("rule_name") and str(row["rule_name"]).strip()
    )
    techniques: set[str] = set()
    for row in rows:
        raw = row.get("mitre_techniques")
        if isinstance(raw, list):
            techniques.update(str(value) for value in raw if str(value))

    updated = (
        await db.execute(
            text(
                "UPDATE aisoc_cases SET "
                "  alert_ids = CAST(:alert_ids AS UUID[]), "
                "  rules = CAST(:rules AS JSONB), "
                "  mitre_techniques = CAST(:techniques AS JSONB), "
                "  updated_at = now() "
                "WHERE id = :case_id AND tenant_id = :tenant_id"
            ).bindparams(
                case_id=case_id,
                tenant_id=tenant_id,
                alert_ids=alert_ids,
                rules=json.dumps(dict(rules), sort_keys=True),
                techniques=json.dumps(sorted(techniques)),
            )
        )
    ).rowcount
    if updated != 1:
        raise CaseOperationError("case_not_found", "case disappeared during rollup", status_code=404)
    return alert_ids, len(alert_ids), occurrences


async def add_system_note(
    db: AsyncSession,
    tenant_id: UUID,
    case_id: UUID,
    actor: str,
    body: str,
) -> None:
    """Add an audit-visible note to the live case timeline source."""

    await db.execute(
        text(
            "INSERT INTO aisoc_case_comments "
            "  (case_id, tenant_id, author, body, is_system) "
            "VALUES (:case_id, :tenant_id, :author, :body, true)"
        ).bindparams(
            case_id=case_id,
            tenant_id=tenant_id,
            author=actor,
            body=body[:4000],
        )
    )


def merge_observable_graphs(
    target: Mapping[str, Any] | None,
    source: Mapping[str, Any] | None,
) -> dict[str, list[dict[str, Any]]]:
    """Deterministically union observable graph nodes and edges."""

    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[str, dict[str, Any]] = {}
    for graph in (target or {}, source or {}):
        for node in graph.get("nodes", []) if isinstance(graph, Mapping) else []:
            if not isinstance(node, Mapping):
                continue
            key = str(node.get("id") or json.dumps(node, sort_keys=True, default=str))
            nodes[key] = dict(node)
        for edge in graph.get("edges", []) if isinstance(graph, Mapping) else []:
            if not isinstance(edge, Mapping):
                continue
            key = json.dumps(
                [edge.get("source"), edge.get("target"), edge.get("relation")],
                sort_keys=True,
                default=str,
            )
            edges[key] = dict(edge)
    return {
        "nodes": [nodes[key] for key in sorted(nodes)],
        "edges": [edges[key] for key in sorted(edges)],
    }


def merge_evidence_chains(
    target: Iterable[Mapping[str, Any]] | None,
    source: Iterable[Mapping[str, Any]] | None,
) -> list[dict[str, Any]]:
    """Deduplicate evidence-chain objects without discarding either case's evidence."""

    evidence: dict[str, dict[str, Any]] = {}
    for chain in (target or [], source or []):
        for item in chain:
            if not isinstance(item, Mapping):
                continue
            key = str(item.get("id") or json.dumps(item, sort_keys=True, default=str))
            evidence[key] = dict(item)
    return [evidence[key] for key in sorted(evidence)]


async def load_case_snapshot(
    db: AsyncSession,
    tenant_id: UUID,
    case_id: UUID,
) -> Mapping[str, Any]:
    """Read a current tenant-owned case row without taking a lock."""

    row = (
        await db.execute(
            text(
                f"SELECT {_CASE_COLUMNS} FROM aisoc_cases "
                "WHERE tenant_id = :tenant_id AND id = :case_id"
            ).bindparams(tenant_id=tenant_id, case_id=case_id)
        )
    ).mappings().one_or_none()
    if row is None:
        raise CaseOperationError("case_not_found", "case not found for this tenant", status_code=404)
    return row
