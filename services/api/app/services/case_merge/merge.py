"""Atomic merge and unmerge operations for canonical case members."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.services.case_merge.errors import CaseOperationError
from app.services.case_merge.store import (
    add_system_note,
    assert_no_noncanonical_members,
    canonical_alert_rows,
    lock_cases,
    membership_revision,
    merge_evidence_chains,
    merge_observable_graphs,
    recompute_case_rollup,
)

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_TRANSFER_TABLES = ("aisoc_case_comments", "aisoc_case_tasks")


def _uuid_equals(value: Any, expected: UUID) -> bool:
    try:
        return UUID(str(value)) == expected
    except (TypeError, ValueError):
        return False


def _require_case(
    cases: Mapping[UUID, Mapping[str, Any]],
    case_id: UUID,
    role: str,
) -> Mapping[str, Any]:
    case = cases.get(case_id)
    if case is None:
        raise CaseOperationError(
            "case_not_found",
            f"{role} case not found for this tenant",
            status_code=404,
        )
    return case


def _assert_expected_membership(
    actual_ids: list[str],
    *,
    expected_count: int,
    expected_revision: str | None,
    role: str,
) -> None:
    if len(actual_ids) != expected_count:
        raise CaseOperationError(
            f"stale_{role}_alerts",
            f"expected {expected_count} canonical alerts, found {len(actual_ids)}",
            context={
                "expected_alerts": expected_count,
                "actual_alerts": len(actual_ids),
                "membership_revision": membership_revision(actual_ids),
            },
        )
    if expected_revision and membership_revision(actual_ids) != expected_revision:
        raise CaseOperationError(
            f"stale_{role}_membership",
            "case membership changed after the suggestion was loaded",
            context={
                "expected_revision": expected_revision,
                "actual_revision": membership_revision(actual_ids),
            },
        )


async def _transfer_case_objects(
    db: AsyncSession,
    tenant_id: UUID,
    source_id: UUID,
    target_id: UUID,
) -> dict[str, list[str]]:
    moved: dict[str, list[str]] = {}
    for table in _TRANSFER_TABLES:
        timestamp_clause = ", updated_at = now()" if table == "aisoc_case_tasks" else ""
        rows = (
            await db.execute(
                text(
                    f"UPDATE {table} SET case_id = :target_id{timestamp_clause} "
                    "WHERE tenant_id = :tenant_id AND case_id = :source_id "
                    "RETURNING id"
                ).bindparams(
                    tenant_id=tenant_id,
                    source_id=source_id,
                    target_id=target_id,
                )
            )
        ).scalars().all()
        moved[table] = [str(row) for row in rows]
    return moved


async def _move_scope_if_available(
    db: AsyncSession,
    tenant_id: UUID,
    source_id: UUID,
    target_id: UUID,
) -> tuple[bool, bool]:
    target_has_scope = (
        await db.execute(
            text(
                "SELECT EXISTS ("
                "SELECT 1 FROM case_alert_scopes "
                "WHERE tenant_id = :tenant_id AND case_id = :target_id)"
            ).bindparams(tenant_id=tenant_id, target_id=target_id)
        )
    ).scalar_one()
    if not target_has_scope:
        moved = (
            await db.execute(
                text(
                    "UPDATE case_alert_scopes SET case_id = :target_id, updated_at = now() "
                    "WHERE tenant_id = :tenant_id AND case_id = :source_id "
                    "RETURNING case_id"
                ).bindparams(
                    tenant_id=tenant_id,
                    source_id=source_id,
                    target_id=target_id,
                )
            )
        ).scalar_one_or_none()
        return moved is not None, False

    source_has_scope = (
        await db.execute(
            text(
                "SELECT EXISTS ("
                "SELECT 1 FROM case_alert_scopes "
                "WHERE tenant_id = :tenant_id AND case_id = :source_id)"
            ).bindparams(tenant_id=tenant_id, source_id=source_id)
        )
    ).scalar_one()
    return False, bool(source_has_scope)


async def _related_object_warnings(
    db: AsyncSession,
    tenant_id: UUID,
    source_id: UUID,
) -> list[str]:
    warnings: list[str] = []
    row = (
        await db.execute(
            text(
                "SELECT "
                "(SELECT COUNT(*) FROM case_external_refs r "
                " JOIN aisoc_cases c ON c.id = r.case_id "
                " WHERE c.tenant_id = :tenant_id AND r.case_id = :source_id) AS external_refs, "
                "(SELECT COUNT(*) FROM case_tkg_evaluations e "
                " WHERE e.tenant_id = :tenant_id AND e.case_id = :source_id) AS tkg_evaluations"
            ).bindparams(tenant_id=tenant_id, source_id=source_id)
        )
    ).mappings().one()
    if int(row.get("external_refs") or 0):
        warnings.append("source_external_refs_remain_on_tombstone")
    if int(row.get("tkg_evaluations") or 0):
        warnings.append("source_tkg_history_remains_on_tombstone")
    return warnings


_MERGE_STATUS_RANK = {
    "investigating": 0,
    "in_progress": 0,
    "contained": 1,
    "triaged": 2,
    "pending": 2,
    "new": 3,
    "open": 3,
    "resolved": 4,
}


def merged_case_status(source_status: str | None, target_status: str | None) -> str:
    """Return the more active lifecycle status for a merged target case."""
    normalized_source = str(source_status or "new").strip().lower()
    normalized_target = str(target_status or "new").strip().lower()

    if normalized_source not in _MERGE_STATUS_RANK and normalized_source != "closed":
        normalized_source = "new"
    if normalized_target not in _MERGE_STATUS_RANK and normalized_target != "closed":
        normalized_target = "new"

    if normalized_source == "closed" and normalized_target == "closed":
        return "closed"
    if normalized_source == "closed":
        selected = normalized_target
    elif normalized_target == "closed":
        selected = normalized_source
    else:
        source_rank = _MERGE_STATUS_RANK[normalized_source]
        target_rank = _MERGE_STATUS_RANK[normalized_target]
        selected = normalized_source if source_rank < target_rank else normalized_target

    if selected == "open":
        return "new"
    if selected == "pending":
        return "triaged"
    if selected == "in_progress":
        return "investigating"
    return selected


async def merge_cases(
    db: AsyncSession,
    *,
    tenant_id: UUID,
    source_id: UUID,
    target_id: UUID,
    expected_source_alerts: int,
    actor: str,
    reason: str | None = None,
    method: str = "manual",
    assessment: Mapping[str, Any] | None = None,
    expected_source_revision: str | None = None,
    expected_target_alerts: int | None = None,
    expected_target_revision: str | None = None,
) -> dict[str, Any]:
    """Move all canonical source alerts into a target case in one transaction."""

    if source_id == target_id:
        raise CaseOperationError("same_case", "source and target must differ", status_code=422)
    if method not in {"manual", "tkg_suggested", "api"}:
        raise CaseOperationError("invalid_method", "unsupported merge method", status_code=422)

    locked = await lock_cases(db, tenant_id, [source_id, target_id])
    source = _require_case(locked, source_id, "source")
    target = _require_case(locked, target_id, "target")
    if source.get("merge_state") != "active":
        raise CaseOperationError("source_already_merged", "source case is already a tombstone")
    if target.get("merge_state") != "active":
        raise CaseOperationError("target_is_merged", "target case is a merge tombstone")

    await assert_no_noncanonical_members(db, tenant_id, source_id)
    await assert_no_noncanonical_members(db, tenant_id, target_id)
    source_rows = await canonical_alert_rows(db, tenant_id, source_id, lock=True)
    target_rows = await canonical_alert_rows(db, tenant_id, target_id, lock=True)
    source_ids = [str(row["id"]) for row in source_rows]
    target_ids = [str(row["id"]) for row in target_rows]
    if not source_ids:
        raise CaseOperationError("no_source_alerts", "source case has no canonical alerts")
    _assert_expected_membership(
        source_ids,
        expected_count=expected_source_alerts,
        expected_revision=expected_source_revision,
        role="source",
    )
    if expected_target_alerts is not None:
        _assert_expected_membership(
            target_ids,
            expected_count=expected_target_alerts,
            expected_revision=expected_target_revision,
            role="target",
        )

    moved_rows = (
        await db.execute(
            text(
                "UPDATE alerts SET "
                "  case_id = :target_id, attached_via = 'case_merge', updated_at = now() "
                "WHERE tenant_id = :tenant_id "
                "  AND case_id = :source_id "
                "  AND id = ANY(CAST(:ids AS UUID[])) "
                "  AND canonical_alert_id IS NULL "
                "  AND funnel_stage IS DISTINCT FROM 'deduplicated' "
                "RETURNING id, occurrence_count"
            ).bindparams(
                tenant_id=tenant_id,
                source_id=source_id,
                target_id=target_id,
                ids=source_ids,
            )
        )
    ).mappings().all()
    if len(moved_rows) != len(source_ids):
        raise CaseOperationError(
            "stale_source_membership",
            "source membership changed while the merge was in progress",
            context={"expected": len(source_ids), "moved": len(moved_rows)},
        )

    # Witness links follow their Case. Drop a duplicate first so the
    # (tenant_id, case_id, alert_id) key cannot collide.
    await db.execute(
        text(
            "DELETE FROM case_dedup_witnesses s "
            "USING case_dedup_witnesses t "
            "WHERE s.tenant_id = :tenant_id AND t.tenant_id = :tenant_id "
            "  AND s.case_id = :source_id AND t.case_id = :target_id "
            "  AND s.alert_id = t.alert_id"
        ).bindparams(
            tenant_id=tenant_id,
            source_id=source_id,
            target_id=target_id,
        )
    )
    await db.execute(
        text(
            "UPDATE case_dedup_witnesses SET case_id = :target_id "
            "WHERE tenant_id = :tenant_id AND case_id = :source_id"
        ).bindparams(
            tenant_id=tenant_id,
            source_id=source_id,
            target_id=target_id,
        )
    )

    moved_objects = await _transfer_case_objects(db, tenant_id, source_id, target_id)
    scope_moved, scope_conflict = await _move_scope_if_available(
        db, tenant_id, source_id, target_id
    )
    warnings = await _related_object_warnings(db, tenant_id, source_id)
    if scope_conflict:
        warnings.append("source_scope_not_moved_target_has_scope")

    merged_graph = merge_observable_graphs(
        target.get("observable_graph"), source.get("observable_graph")
    )
    merged_evidence = merge_evidence_chains(
        target.get("evidence_chain"), source.get("evidence_chain")
    )
    merged_severity = max(
        [str(source.get("severity") or "medium"), str(target.get("severity") or "medium")],
        key=lambda value: _SEVERITY_RANK.get(value, _SEVERITY_RANK["medium"]),
    )
    merged_status = merged_case_status(
        source.get("status"),
        target.get("status"),
    )
    await db.execute(
        text(
            "UPDATE aisoc_cases SET "
            "  observable_graph = CAST(:graph AS JSONB), "
            "  evidence_chain = CAST(:evidence AS JSONB), "
            "  severity = :severity, "
            "  status = :status, "
            "  updated_at = now() "
            "WHERE tenant_id = :tenant_id AND id = :target_id"
        ).bindparams(
            tenant_id=tenant_id,
            target_id=target_id,
            graph=json.dumps(merged_graph, default=str),
            evidence=json.dumps(merged_evidence, default=str),
            severity=merged_severity,
            status=merged_status,
        )
    )

    target_ids_after, target_distinct, target_occurrences = await recompute_case_rollup(
        db, tenant_id, target_id
    )
    source_ids_after, _, _ = await recompute_case_rollup(db, tenant_id, source_id)

    snapshot = {
        "source_alert_ids": source_ids,
        "source_status": source.get("status"),
        "target_status_before": target.get("status"),
        "target_status_after": merged_status,
        "source_severity": source.get("severity"),
        "source_rules_before": dict(source.get("rules") or {}),
        "source_observable_graph": source.get("observable_graph") or {},
        "source_evidence_chain": source.get("evidence_chain") or [],
        "target_alert_ids_before": target_ids,
        "target_rules_before": dict(target.get("rules") or {}),
        "target_observable_graph": target.get("observable_graph") or {},
        "target_evidence_chain": target.get("evidence_chain") or [],
        "moved_alert_ids": [str(row["id"]) for row in moved_rows],
        "occurrence_counts": {
            str(row["id"]): max(1, int(row["occurrence_count"] or 1)) for row in moved_rows
        },
        "moved_objects": moved_objects,
        "scope_moved": scope_moved,
        "warnings": warnings,
    }
    merge_id = (
        await db.execute(
            text(
                "INSERT INTO case_merges ("
                "  tenant_id, target_case_id, source_case_id, method, reason, "
                "  expected_source_alerts, moved_alert_count, assessment, snapshot, merged_by"
                ") VALUES ("
                "  :tenant_id, :target_id, :source_id, :method, :reason, "
                "  :expected_source_alerts, :moved_alert_count, "
                "  CAST(:assessment AS JSONB), CAST(:snapshot AS JSONB), :actor"
                ") RETURNING id"
            ).bindparams(
                tenant_id=tenant_id,
                target_id=target_id,
                source_id=source_id,
                method=method,
                reason=reason,
                expected_source_alerts=expected_source_alerts,
                moved_alert_count=len(moved_rows),
                assessment=json.dumps(dict(assessment), default=str) if assessment else None,
                snapshot=json.dumps(snapshot, default=str),
                actor=actor,
            )
        )
    ).scalar_one()

    await db.execute(
        text(
            "UPDATE aisoc_cases SET "
            "  merge_state = 'merged', merged_into_case_id = :target_id, "
            "  merged_at = now(), merged_by = :actor, updated_at = now() "
            "WHERE tenant_id = :tenant_id AND id = :source_id"
        ).bindparams(
            tenant_id=tenant_id,
            source_id=source_id,
            target_id=target_id,
            actor=actor,
        )
    )

    source_label = str(source.get("case_number") or str(source_id)[:8])
    target_label = str(target.get("case_number") or str(target_id)[:8])
    await add_system_note(
        db,
        tenant_id,
        source_id,
        actor,
        f"Case merged into {target_label} with {len(moved_rows)} canonical alert(s).",
    )
    await add_system_note(
        db,
        tenant_id,
        target_id,
        actor,
        f"Merged case {source_label} with {len(moved_rows)} canonical alert(s).",
    )

    return {
        "merge_id": UUID(str(merge_id)),
        "source_case_id": source_id,
        "target_case_id": target_id,
        "moved_alerts": len(moved_rows),
        "target_alert_count": target_distinct,
        "target_occurrence_count": target_occurrences,
        "target_alert_ids": target_ids_after,
        "source_alert_ids": source_ids_after,
        "warnings": warnings,
        "undone_at": None,
    }


async def unmerge_case(
    db: AsyncSession,
    *,
    tenant_id: UUID,
    source_id: UUID,
    actor: str,
) -> dict[str, Any]:
    """Restore the exact active merge transaction when no alert moved again."""

    merge_row = (
        await db.execute(
            text(
                "SELECT * FROM case_merges "
                "WHERE tenant_id = :tenant_id AND source_case_id = :source_id "
                "  AND undone_at IS NULL "
                "FOR UPDATE"
            ).bindparams(tenant_id=tenant_id, source_id=source_id)
        )
    ).mappings().one_or_none()
    if merge_row is None:
        raise CaseOperationError("not_merged", "case has no active merge transaction")

    target_id = UUID(str(merge_row["target_case_id"]))
    locked = await lock_cases(db, tenant_id, [source_id, target_id])
    source = _require_case(locked, source_id, "source")
    target = _require_case(locked, target_id, "target")
    if source.get("merge_state") != "merged":
        raise CaseOperationError("merge_state_conflict", "source case is not marked merged")
    if target.get("merge_state") != "active":
        raise CaseOperationError("target_is_merged", "merge target is no longer active")

    snapshot = merge_row.get("snapshot") or {}
    moved_ids = sorted({str(value) for value in snapshot.get("moved_alert_ids", [])})
    if not moved_ids:
        raise CaseOperationError("empty_snapshot", "merge audit snapshot has no moved alerts")

    rows = (
        await db.execute(
            text(
                "SELECT id, case_id, attached_via, canonical_alert_id, funnel_stage "
                "FROM alerts WHERE tenant_id = :tenant_id "
                "  AND id = ANY(CAST(:ids AS UUID[])) "
                "ORDER BY id FOR UPDATE"
            ).bindparams(tenant_id=tenant_id, ids=moved_ids)
        )
    ).mappings().all()
    by_id = {str(row["id"]): row for row in rows}
    missing = [alert_id for alert_id in moved_ids if alert_id not in by_id]
    conflicts = [
        alert_id
        for alert_id in moved_ids
        if alert_id in by_id
        and (
            not _uuid_equals(by_id[alert_id].get("case_id"), target_id)
            or by_id[alert_id].get("attached_via") != "case_merge"
            or by_id[alert_id].get("canonical_alert_id") is not None
            or by_id[alert_id].get("funnel_stage") == "deduplicated"
        )
    ]
    if missing or conflicts:
        raise CaseOperationError(
            "unmerge_conflict",
            "one or more alerts moved or became non-canonical after the merge",
            context={"missing_alert_ids": missing[:100], "conflicting_alert_ids": conflicts[:100]},
        )

    restored = (
        await db.execute(
            text(
                "UPDATE alerts SET case_id = :source_id, "
                "  attached_via = 'case_merge_restore', updated_at = now() "
                "WHERE tenant_id = :tenant_id "
                "  AND id = ANY(CAST(:ids AS UUID[])) "
                "  AND case_id = :target_id "
                "  AND attached_via = 'case_merge' "
                "  AND canonical_alert_id IS NULL "
                "  AND funnel_stage IS DISTINCT FROM 'deduplicated' "
                "RETURNING id"
            ).bindparams(
                tenant_id=tenant_id,
                source_id=source_id,
                target_id=target_id,
                ids=moved_ids,
            )
        )
    ).scalars().all()
    if len(restored) != len(moved_ids):
        raise CaseOperationError("unmerge_conflict", "alert restore set changed during unmerge")

    # Witness links whose canonical winner moved back to the source Case follow.
    if moved_ids:
        await db.execute(
            text(
                "DELETE FROM case_dedup_witnesses s "
                "USING case_dedup_witnesses t "
                "WHERE s.tenant_id = :tenant_id AND t.tenant_id = :tenant_id "
                "  AND s.case_id = :target_id AND t.case_id = :source_id "
                "  AND s.alert_id = t.alert_id "
                "  AND s.canonical_alert_id = ANY(CAST(:ids AS UUID[]))"
            ).bindparams(
                tenant_id=tenant_id,
                source_id=source_id,
                target_id=target_id,
                ids=moved_ids,
            )
        )
        await db.execute(
            text(
                "UPDATE case_dedup_witnesses SET case_id = :source_id "
                "WHERE tenant_id = :tenant_id AND case_id = :target_id "
                "  AND canonical_alert_id = ANY(CAST(:ids AS UUID[]))"
            ).bindparams(
                tenant_id=tenant_id,
                source_id=source_id,
                target_id=target_id,
                ids=moved_ids,
            )
        )

    if snapshot.get("scope_moved"):
        scope_rows = (
            await db.execute(
                text(
                    "SELECT case_id FROM case_alert_scopes "
                    "WHERE tenant_id = :tenant_id "
                    "  AND case_id IN (:source_id, :target_id) "
                    "FOR UPDATE"
                ).bindparams(
                    tenant_id=tenant_id,
                    source_id=source_id,
                    target_id=target_id,
                )
            )
        ).scalars().all()
        scope_ids = {UUID(str(value)) for value in scope_rows}
        if source_id in scope_ids or target_id not in scope_ids:
            raise CaseOperationError(
                "unmerge_scope_conflict",
                "the case alert scope changed after the merge",
            )
        await db.execute(
            text(
                "UPDATE case_alert_scopes SET case_id = :source_id, updated_at = now() "
                "WHERE tenant_id = :tenant_id AND case_id = :target_id"
            ).bindparams(
                tenant_id=tenant_id,
                source_id=source_id,
                target_id=target_id,
            )
        )

    await db.execute(
        text(
            "UPDATE aisoc_cases SET "
            "  observable_graph = CAST(:graph AS JSONB), "
            "  evidence_chain = CAST(:evidence AS JSONB), "
            "  rules = CAST(:rules AS JSONB), "
            "  merge_state = 'active', merged_into_case_id = NULL, "
            "  merged_at = NULL, merged_by = NULL, updated_at = now() "
            "WHERE tenant_id = :tenant_id AND id = :source_id"
        ).bindparams(
            tenant_id=tenant_id,
            source_id=source_id,
            graph=json.dumps(snapshot.get("source_observable_graph") or {}, default=str),
            evidence=json.dumps(snapshot.get("source_evidence_chain") or [], default=str),
            rules=json.dumps(snapshot.get("source_rules_before") or {}, default=str),
        )
    )
    await db.execute(
        text(
            "UPDATE case_merges SET undone_at = now(), undone_by = :actor "
            "WHERE tenant_id = :tenant_id AND id = :merge_id AND undone_at IS NULL"
        ).bindparams(
            tenant_id=tenant_id,
            merge_id=merge_row["id"],
            actor=actor,
        )
    )

    source_ids_after, _, _ = await recompute_case_rollup(db, tenant_id, source_id)
    target_ids_after, target_distinct, target_occurrences = await recompute_case_rollup(
        db, tenant_id, target_id
    )
    await add_system_note(db, tenant_id, source_id, actor, "Merge undone; canonical alerts restored.")
    await add_system_note(db, tenant_id, target_id, actor, "A merge into this case was undone.")

    return {
        "merge_id": UUID(str(merge_row["id"])),
        "source_case_id": source_id,
        "target_case_id": target_id,
        "restored_alerts": len(restored),
        "source_alert_ids": source_ids_after,
        "target_alert_ids": target_ids_after,
        "target_alert_count": target_distinct,
        "target_occurrence_count": target_occurrences,
    }
