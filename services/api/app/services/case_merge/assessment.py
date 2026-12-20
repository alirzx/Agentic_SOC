"""Read-only TKG evidence enrichment for one case-pair assessment."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from itertools import combinations
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.services.case_merge.anchors import MERGE_ANCHOR_CAP, select_anchors
from app.services.case_merge.candidates import (
    _candidate_payload,
    load_case_cards,
    local_merge_score,
    shared_entities,
)
from app.services.case_merge.errors import CaseOperationError
from app.services.case_merge.metrics import merge_projection
from app.services.case_merge.progress import AssessmentJob
from app.services.case_merge.rationale import evidence_hash, merge_rationale
from app.services.case_merge.store import canonical_alert_rows
from app.services.tkg_evaluation.attribution import attribute_alerts
from app.services.tkg_evaluation.bundle import normalize_alert
from app.services.tkg_evaluation.client import TkgClient, TkgError


def _hops_from_result(result: dict[str, Any]) -> int | None:
    structured = result.get("structuredContent")
    if not isinstance(structured, dict):
        return None
    hops = structured.get("hops")
    return int(hops) if isinstance(hops, int) else None


def classify_tkg_readiness(readiness: dict[str, Any]) -> tuple[str, str]:
    """Translate a TKG readiness envelope into an operator-facing outcome."""

    if readiness.get("ready") is True:
        return (
            "tkg_ready",
            "TKG is reachable and the selected knowledge base contains graph entities.",
        )
    counts = readiness.get("counts") if isinstance(readiness.get("counts"), dict) else {}
    nodes = int(counts.get("nodes") or 0)
    reason = str(readiness.get("error") or "")
    if nodes == 0 and not reason:
        return (
            "tkg_graph_empty",
            "TKG answered, but this knowledge base has no graph entities yet. "
            "Add and materialize ontology/evidence before relying on graph paths.",
        )
    return (
        "tkg_unavailable",
        f"TKG could not be used for this assessment ({reason or 'readiness check failed'}). "
        "The local evidence score is still shown.",
    )


_GENERIC_TKG_ENTITY_VALUES = frozenset({
    "unknown",
    "none",
    "null",
    "n/a",
    "unspecified",
    "attacker",
    "victim",
    "system",
    "localhost",
    "(nohost)",
})
_GRAPH_EVIDENCE_KINDS = frozenset({
    "ip",
    "domain",
    "hash",
    "process",
    "process_name",
    "process_guid",
    "url",
    "file",
    "registry",
    "command",
    "service",
    "registry_value",
    "cloud_resource",
    "certificate",
    "user",
    "email_address",
    "email_subject",
    "signature",
    "user_agent",
})


def graph_evidence_entities(shared: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep typed, distinguishing entities away from generic and host-only paths."""

    candidates = [
        item
        for item in shared
        if str(item.get("kind") or "") in _GRAPH_EVIDENCE_KINDS
        and str(item.get("value") or "").strip().casefold() not in _GENERIC_TKG_ENTITY_VALUES
        and str(item.get("kind") or "") != "host"
    ]
    if not candidates:
        return []
    return candidates


def tkg_unavailable_message(reason: str) -> str:
    messages = {
        "tkg_binding_not_configured": (
            "No enabled TKG evaluation binding exists for this workspace. "
            "Configure a KB, source, reader credential, and binding first."
        ),
        "binding_credential_unavailable": (
            "The TKG binding exists, but its reader credential file is missing or unreadable."
        ),
        "binding_credential_invalid": (
            "The TKG binding exists, but its reader credential is invalid."
        ),
        "instance_origin_invalid": (
            "The TKG binding exists, but its server origin is not configured for this environment."
        ),
        "binding_unavailable": (
            "The selected TKG binding is disabled or belongs to another workspace."
        ),
    }
    return messages.get(
        reason,
        f"TKG is not usable for this assessment ({reason or 'binding unavailable'}).",
    )


async def _rule_frequency(db: AsyncSession, tenant_id: UUID) -> dict[str, int]:
    rows = (
        await db.execute(
            text(
                "SELECT COALESCE(rule_name, '(none)') AS rule_name, COUNT(*) AS count "
                "FROM alerts WHERE tenant_id = :tenant_id "
                "GROUP BY COALESCE(rule_name, '(none)')"
            ).bindparams(tenant_id=tenant_id)
        )
    ).mappings().all()
    return {str(row["rule_name"]): int(row["count"]) for row in rows}


async def _record_anchors(
    db: AsyncSession,
    *,
    tenant_id: UUID,
    case_id: UUID,
    counterpart_id: UUID,
    anchors: list[dict[str, Any]],
    status_by_identifier: dict[str, str],
) -> None:
    values = [
        {
            "tenant_id": tenant_id,
            "case_id": case_id,
            "counterpart_case_id": counterpart_id,
            "alert_id": UUID(str(anchor["alert_id"])),
            "role": "anchor",
            "rule_name": anchor.get("rule_name"),
            "reason": "case_pair_merge_assessment",
            "resolve_status": status_by_identifier.get(str(anchor.get("identifier"))),
        }
        for anchor in anchors
    ]
    if values:
        await db.execute(
            text(
                "INSERT INTO case_merge_evidence ("
                "  tenant_id, case_id, counterpart_case_id, alert_id, role, "
                "  rule_name, reason, resolve_status"
                ") VALUES ("
                "  :tenant_id, :case_id, :counterpart_case_id, :alert_id, :role, "
                "  :rule_name, :reason, :resolve_status"
                ")"
            ),
            values,
        )


async def _graph_paths(
    client: TkgClient,
    shared: list[dict[str, Any]],
    *,
    limit: int = 5,
    budget_s: float = 20.0,
) -> tuple[float, list[dict[str, Any]], list[str]]:
    chosen = shared[:limit]
    links: list[dict[str, Any]] = []
    limitations: list[str] = []
    best = 0.0

    async def inspect() -> None:
        nonlocal best
        for from_entity, to_entity in list(combinations(chosen, 2))[:10]:
            try:
                result = await client.mcp_tool(
                    "paths_between",
                    {
                        "from": str(from_entity["value"]),
                        "to": str(to_entity["value"]),
                        "max_hops": 3,
                    },
                )
            except TkgError as exc:
                limitations.append(f"graph_path:{exc.code}")
                continue
            hops = _hops_from_result(result)
            score = 1.0 if hops is not None and hops <= 2 else 0.5 if hops == 3 else 0.0
            best = max(best, score)
            links.append(
                {
                    "from_entity": str(from_entity["value"]),
                    "to_entity": str(to_entity["value"]),
                    "hops": hops,
                    "score": score,
                }
            )

    try:
        async with asyncio.timeout(budget_s):
            await inspect()
    except TimeoutError:
        limitations.append("graph_path_budget_exhausted")
    return best, links, limitations


async def assess_merge(
    db: AsyncSession,
    *,
    tenant_id: UUID,
    left_id: UUID,
    right_id: UUID,
    client: TkgClient | None,
    job: AssessmentJob | None = None,
    tkg_requested: bool = True,
    tkg_unavailable_reason: str = "tkg_binding_not_configured",
) -> dict[str, Any]:
    """Assess a pair using local evidence and optional read-only TKG graph paths."""

    if left_id == right_id:
        raise CaseOperationError("same_case", "left and right cases must differ", status_code=422)
    cards = await load_case_cards(db, tenant_id, case_ids=[left_id, right_id], limit=2)
    left = cards.get(left_id)
    right = cards.get(right_id)
    if left is None or right is None:
        raise CaseOperationError("case_not_found", "one or both cases are not active in this tenant", status_code=404)

    if job is not None:
        job.touch(state="running", stage="precheck")
    source, target = (left, right) if left.created_at >= right.created_at else (right, left)
    candidate = _candidate_payload(source, target)
    shared = shared_entities(left, right)
    local_score, conflicts = local_merge_score(left, right)
    left_rows = [dict(row) for row in await canonical_alert_rows(db, tenant_id, left_id, lock=False)]
    right_rows = [dict(row) for row in await canonical_alert_rows(db, tenant_id, right_id, lock=False)]

    limitations: list[str] = []
    evidence_mode = "local"
    attribution: dict[str, Any] = {
        "alerts": [],
        "resolved": 0,
        "facts": 0,
        "real_facts": 0,
        "synthetic_facts": 0,
        "pending": 0,
        "partial": False,
    }
    anchors: list[dict[str, Any]] = []
    identifiers: list[str] = []
    graph_links: list[dict[str, Any]] = []
    graph_score = 0.0
    status_by_identifier: dict[str, str] = {}
    readiness: dict[str, Any] = {}
    tkg_available = False
    tkg_status = "tkg_not_requested"
    tkg_message = (
        "TKG was intentionally skipped for this control run. "
        "This assessment uses local case evidence only."
    )

    if tkg_requested and client is not None:
        if job is not None:
            job.touch(stage="readiness")
        readiness = await client.readiness()
        tkg_status, tkg_message = classify_tkg_readiness(readiness)
        tkg_available = tkg_status == "tkg_ready"
        if not tkg_available:
            limitations.append(tkg_status)
    elif tkg_requested:
        tkg_status = "tkg_not_configured"
        tkg_message = tkg_unavailable_message(tkg_unavailable_reason)
        limitations.append(tkg_unavailable_reason or tkg_status)

    if tkg_available and client is not None:
        if job is not None:
            job.touch(stage="anchors")
        frequency = await _rule_frequency(db, tenant_id)
        left_anchors = select_anchors(left_rows, frequency, cap=MERGE_ANCHOR_CAP)
        right_anchors = select_anchors(right_rows, frequency, cap=MERGE_ANCHOR_CAP)
        rows_by_id = {str(row["id"]): row for row in [*left_rows, *right_rows]}
        use_row_id = client.cfg.evaluation_identity == "security_alert"
        for owner_id, selected in (
            (left_id, left_anchors),
            (right_id, right_anchors),
        ):
            for anchor in selected:
                row = rows_by_id[str(anchor["alert_id"])]
                normalized = normalize_alert(row)
                identifier = (
                    str(row["id"])
                    if use_row_id
                    else str(normalized.get("notable_id") or row["id"])
                )
                enriched = dict(anchor)
                enriched["owner_case_id"] = str(owner_id)
                enriched["identifier"] = identifier
                anchors.append(enriched)
                identifiers.append(identifier)

        if job is not None:
            job.touch(stage="resolve")
        attribution = await attribute_alerts(
            client,
            identifiers,
            budget_s=20.0,
            context_limit=40,
        )
        status_by_identifier = {
            str(row.get("alert_id")): str(row.get("status") or "unknown")
            for row in attribution.get("alerts") or []
        }
        await _record_anchors(
            db,
            tenant_id=tenant_id,
            case_id=left_id,
            counterpart_id=right_id,
            anchors=[anchor for anchor in anchors if anchor["owner_case_id"] == str(left_id)],
            status_by_identifier=status_by_identifier,
        )
        await _record_anchors(
            db,
            tenant_id=tenant_id,
            case_id=right_id,
            counterpart_id=left_id,
            anchors=[anchor for anchor in anchors if anchor["owner_case_id"] == str(right_id)],
            status_by_identifier=status_by_identifier,
        )

        if job is not None:
            job.touch(stage="graph")
        evidence_entities = graph_evidence_entities(shared)
        if len(evidence_entities) >= 2:
            graph_score, graph_links, graph_limitations = await _graph_paths(client, evidence_entities)
            limitations.extend(graph_limitations)
        elif evidence_entities:
            limitations.append("graph_path_needs_two_typed_shared_entities")
        elif shared:
            limitations.append("graph_path_host_or_generic_only")

        resolved_count = int(attribution.get("resolved") or 0)
        resolved_identifiers = {
            identifier
            for identifier, status in status_by_identifier.items()
            if str(status).lower() not in {"unknown", "pending", "missing", "unresolved", "failed"}
        }
        left_identifiers = {
            str(anchor["identifier"])
            for anchor in anchors
            if anchor.get("owner_case_id") == str(left_id)
        }
        right_identifiers = {
            str(anchor["identifier"])
            for anchor in anchors
            if anchor.get("owner_case_id") == str(right_id)
        }
        if graph_score > 0 and left_identifiers & resolved_identifiers and right_identifiers & resolved_identifiers:
            evidence_mode = "full"
        elif resolved_count > 0:
            evidence_mode = "anchors"
        else:
            evidence_mode = "local"

        if resolved_count == 0:
            tkg_status = "tkg_no_resolved_anchors"
            tkg_message = (
                f"TKG resolved 0 of {len(identifiers)} selected anchor alerts. "
                "The displayed score remains local-only until evidence is ingested and materialized."
            )
            limitations.append("tkg_no_resolved_anchors")
        elif graph_score > 0:
            tkg_status = "tkg_graph_evidence"
            tkg_message = (
                f"TKG resolved {resolved_count} of {len(identifiers)} selected anchors "
                f"and found at least one graph path across {len(graph_links)} check(s)."
            )
        else:
            tkg_status = "tkg_partial"
            tkg_message = (
                f"TKG resolved {resolved_count} of {len(identifiers)} selected anchors. "
                f"The shared entities were checked {len(graph_links)} time(s), but no graph path was returned. "
                "The score remains local-only and capped for review."
            )
            limitations.append("tkg_no_graph_path")

    if job is not None:
        job.touch(stage="rationale")
    components = dict(local_score["components"])
    components["graph_path"] = graph_score
    raw_total = 100 * max(
        0.0,
        min(
            1.0,
            0.30 * float(components["entity_overlap"])
            + 0.25 * float(components["temporal_continuity"])
            + 0.20 * graph_score
            + 0.15 * float(components["technique_continuity"])
            + 0.10 * float(components["rule_family"])
            + float(components["conflict_penalty"]),
        ),
    )
    raw_total = round(raw_total, 1)
    actionable_total = (
        raw_total
        if bool(local_score["eligible"])
        else min(raw_total, 44.9)
    )
    actionable_total = round(actionable_total, 1)
    score = {
        "total": raw_total,
        "raw_total": raw_total,
        "actionable_total": actionable_total,
        "eligible": bool(local_score["eligible"]),
        "eligibility": local_score["eligibility"],
        "positive_families": local_score["positive_families"],
        "nearest_event_gap_seconds": local_score["nearest_event_gap_seconds"],
        "components": components,
    }
    resolved_anchors = int(attribution.get("resolved") or 0)
    sampled = len(identifiers)
    confidence = score["actionable_total"] / 100
    if sampled:
        confidence *= min(1.0, resolved_anchors / sampled)
    changes = merge_projection(source.metric_rows, target.metric_rows)
    rationale = merge_rationale(
        left={"label": source.label, "alerts": source.distinct_alerts},
        right={"label": target.label, "alerts": target.distinct_alerts},
        shared_entities=shared,
        graph_links=graph_links,
        conflicts=conflicts,
        score_changes=changes,
        evidence_mode=evidence_mode,
    )
    evidence_payload = {
        "left": source.public(),
        "right": target.public(),
        "shared_entities": shared,
        "graph_links": graph_links,
        "conflicts": conflicts,
        "score": score,
        "data_quality": {
            "anchors_sampled": sampled,
            "anchors_resolved": resolved_anchors,
        },
    }
    result = {
        **candidate,
        "schema_version": "aisoc.case-merge-assessment.v1",
        "tenant_id": str(tenant_id),
        "left_case_id": str(left_id),
        "right_case_id": str(right_id),
        "generated_at": datetime.now(UTC).isoformat(),
        "engine": {
            "name": "aisoc.case-merge",
            "version": 1,
            "kb_id": client.cfg.kb_id if client is not None else None,
            "tkg_available": tkg_available,
            "tkg_status": tkg_status,
        },
        "assessment_status": tkg_status if tkg_requested else "tkg_not_requested",
        "assessment_message": tkg_message,
        "score": score,
        "verdict": "hold" if score["actionable_total"] >= 45 else "reject",
        "confidence": round(confidence, 3),
        "rationale": rationale,
        "rationale_source": "template",
        "rationale_meta": {
            "model": None,
            "prompt_version": "case-merge-rationale/v1",
            "evidence_hash": evidence_hash(evidence_payload),
            "fallback_reason": None if tkg_status == "tkg_graph_evidence" else tkg_status,
        },
        "graph_links": graph_links,
        "conflicts": conflicts,
        "score_changes": changes,
        "data_quality": {
            "evidence_mode": evidence_mode,
            "tkg_requested": tkg_requested,
            "tkg_status": tkg_status,
            "tkg_message": tkg_message,
            "graph_nodes": int((readiness.get("counts") or {}).get("nodes") or 0),
            "graph_edges": int((readiness.get("counts") or {}).get("edges") or 0),
            "alerts_total": left.distinct_alerts + right.distinct_alerts,
            "alerts_sampled": sampled,
            "anchors_sampled": sampled,
            "anchors_resolved": resolved_anchors,
            "alerts_resolved": resolved_anchors,
            "alerts_pending": int(attribution.get("pending") or 0),
            "alerts_missing": max(
                0,
                left.distinct_alerts + right.distinct_alerts - resolved_anchors,
            ),
            "synthetic_facts": int(attribution.get("synthetic_facts") or 0),
            "partial": bool(attribution.get("partial"))
            or (tkg_requested and tkg_status != "tkg_graph_evidence"),
            "limitations": list(dict.fromkeys(limitations)),
            "sampling": {
                "policy": "rule+host+day/v1",
                "covered_alert_share": round(
                    sampled / max(1, left.distinct_alerts + right.distinct_alerts),
                    4,
                ),
            },
        },
        "recommendation": {
            "action": "hold" if score["actionable_total"] >= 45 else "reject",
            "reason": rationale.split("\n\n")[-1],
        },
        "review_required": True,
    }
    return result
