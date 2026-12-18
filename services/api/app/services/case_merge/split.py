"""Local split proposals plus atomic split and unsplit operations."""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.services.case_merge.anchors import alert_host, event_time_of
from app.services.case_merge.errors import CaseOperationError
from app.services.case_merge.store import (
    add_system_note,
    assert_no_noncanonical_members,
    canonical_alert_rows,
    load_case_snapshot,
    lock_cases,
    membership_revision,
    recompute_case_rollup,
)
from app.services.case_merge.validation import validate_split_groups

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _group_max_severity(rows: Sequence[Mapping[str, Any]]) -> str:
    values = [str(row.get("severity") or "medium") for row in rows]
    return max(values, key=lambda value: _SEVERITY_RANK.get(value, _SEVERITY_RANK["medium"]))


def _split_evidence(rows: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "kind": "split_alert",
            "alert_id": str(row["id"]),
            "summary": str(row.get("title") or row.get("rule_name") or row["id"]),
            "rule_name": row.get("rule_name"),
            "severity": row.get("severity"),
        }
        for row in rows
    ]


async def propose_split(
    db: AsyncSession,
    *,
    tenant_id: UUID,
    case_id: UUID,
    max_groups: int = 5,
) -> dict[str, Any]:
    """Build deterministic local groups without mutating the case or consulting TKG."""

    case = await load_case_snapshot(db, tenant_id, case_id)
    if case.get("merge_state") != "active":
        raise CaseOperationError("case_is_merged", "cannot propose a split for a merge tombstone")

    rows = await canonical_alert_rows(db, tenant_id, case_id, lock=False)
    by_cluster: dict[tuple[str, str], list[Mapping[str, Any]]] = defaultdict(list)
    for row in rows:
        key = (str(row.get("rule_name") or "(none)"), alert_host(row))
        by_cluster[key].append(row)

    ranked = sorted(
        by_cluster.items(),
        key=lambda item: (-len(item[1]), item[0][0], item[0][1]),
    )
    groups: list[dict[str, Any]] = []
    unassigned_ids: list[str] = []
    for index, ((rule_name, host), cluster) in enumerate(ranked, start=1):
        if len(groups) >= max_groups:
            unassigned_ids.extend(str(row["id"]) for row in cluster)
            continue
        times = sorted(event_time_of(row) for row in cluster)
        techniques = sorted(
            {
                str(value)
                for row in cluster
                for value in (row.get("mitre_techniques") or [])
                if str(value)
            }
        )
        groups.append(
            {
                "group_id": f"g{index}",
                "alert_ids": [str(row["id"]) for row in cluster],
                "label": f"{rule_name} @ {host}",
                "alert_count": len(cluster),
                "severity": _group_max_severity(cluster),
                "host": host,
                "rule_name": rule_name,
                "time_first": times[0].isoformat() if times else None,
                "time_last": times[-1].isoformat() if times else None,
                "mitre_techniques": techniques,
            }
        )

    return {
        "schema_version": "aisoc.case-split-proposal.v1",
        "case_id": str(case_id),
        "generated_at": datetime.now(UTC).isoformat(),
        "membership_revision": membership_revision([str(row["id"]) for row in rows]),
        "engine": {"name": "aisoc.case-split-local", "version": 1, "tkg_available": False},
        "groups": groups,
        "unassigned_alert_ids": unassigned_ids,
        "data_quality": {
            "evidence_mode": "local",
            "alerts_total": len(rows),
            "alerts_sampled": len(rows),
            "alerts_missing": 0,
        },
        "review_required": True,
    }


async def split_case(
    db: AsyncSession,
    *,
    tenant_id: UUID,
    parent_id: UUID,
    groups: Sequence[Mapping[str, Any]],
    expected_parent_alerts: int,
    actor: str,
    reason: str | None = None,
    method: str = "manual",
    allow_singleton: bool = False,
    expected_parent_revision: str | None = None,
) -> dict[str, Any]:
    """Create child cases and move validated canonical groups from the parent."""

    if method not in {"manual", "tkg_suggested", "api"}:
        raise CaseOperationError("invalid_method", "unsupported split method", status_code=422)
    parent = (await lock_cases(db, tenant_id, [parent_id])).get(parent_id)
    if parent is None:
        raise CaseOperationError("case_not_found", "case not found for this tenant", status_code=404)
    if parent.get("merge_state") != "active":
        raise CaseOperationError("case_is_merged", "cannot split a merge tombstone; unmerge first")

    await assert_no_noncanonical_members(db, tenant_id, parent_id)
    parent_rows = await canonical_alert_rows(db, tenant_id, parent_id, lock=True)
    parent_ids = [str(row["id"]) for row in parent_rows]
    if len(parent_ids) != expected_parent_alerts:
        raise CaseOperationError(
            "stale_parent_alerts",
            f"expected {expected_parent_alerts} canonical alerts, found {len(parent_ids)}",
            context={
                "expected_alerts": expected_parent_alerts,
                "actual_alerts": len(parent_ids),
                "membership_revision": membership_revision(parent_ids),
            },
        )
    if expected_parent_revision and membership_revision(parent_ids) != expected_parent_revision:
        raise CaseOperationError(
            "stale_parent_membership",
            "parent membership changed after the proposal was loaded",
            context={
                "expected_revision": expected_parent_revision,
                "actual_revision": membership_revision(parent_ids),
            },
        )

    requested_groups = [
        [str(value) for value in (group.get("alert_ids") or [])]
        for group in groups
    ]
    normalized_groups = validate_split_groups(
        parent_ids=parent_ids,
        groups=requested_groups,
        allow_singleton=allow_singleton,
    )
    row_by_id = {str(row["id"]): row for row in parent_rows}

    created: list[dict[str, Any]] = []
    for index, (group, normalized_ids) in enumerate(
        zip(groups, normalized_groups, strict=True), start=1
    ):
        group_rows = [row_by_id[value] for value in normalized_ids]
        child_id = uuid4()
        child_number = f"CASE-{str(child_id).replace('-', '')[:8].upper()}"
        requested_severity = group.get("severity")
        severity = (
            str(requested_severity)
            if requested_severity in _SEVERITY_RANK
            else _group_max_severity(group_rows)
        )
        title = str(group.get("title") or f"{parent.get('title')} - split {index}")[:500]
        description = f"Split from case {parent.get('case_number') or parent_id}. {reason or ''}".strip()
        tags = {
            "source": "case_split",
            "split_from_case_id": str(parent_id),
            "review_required": True,
        }
        evidence = _split_evidence(group_rows)
        compliance = list(parent.get("compliance_frameworks") or [])

        await db.execute(
            text(
                "INSERT INTO aisoc_cases ("
                "  id, tenant_id, case_number, title, description, severity, status, assignee, "
                "  mitre_techniques, alert_ids, observable_graph, evidence_chain, "
                "  compliance_frameworks, tags, created_by, creation_method, split_from_case_id"
                ") VALUES ("
                "  :id, :tenant_id, :case_number, :title, :description, :severity, 'new', :assignee, "
                "  '[]'::jsonb, '{}'::uuid[], '{}'::jsonb, CAST(:evidence AS JSONB), "
                "  CAST(:compliance AS TEXT[]), CAST(:tags AS JSONB), :actor, 'manual_split', :parent_id"
                ")"
            ).bindparams(
                id=child_id,
                tenant_id=tenant_id,
                case_number=child_number,
                title=title,
                description=description,
                severity=severity,
                assignee=parent.get("assignee"),
                evidence=json.dumps(evidence, default=str),
                compliance=compliance,
                tags=json.dumps(tags, default=str),
                actor=actor,
                parent_id=parent_id,
            )
        )

        moved_rows = (
            await db.execute(
                text(
                    "UPDATE alerts SET case_id = :child_id, "
                    "  attached_via = 'case_split', updated_at = now() "
                    "WHERE tenant_id = :tenant_id "
                    "  AND case_id = :parent_id "
                    "  AND id = ANY(CAST(:ids AS UUID[])) "
                    "  AND canonical_alert_id IS NULL "
                    "  AND funnel_stage IS DISTINCT FROM 'deduplicated' "
                    "RETURNING id"
                ).bindparams(
                    tenant_id=tenant_id,
                    parent_id=parent_id,
                    child_id=child_id,
                    ids=normalized_ids,
                )
            )
        ).scalars().all()
        if len(moved_rows) != len(normalized_ids):
            raise CaseOperationError(
                "stale_group",
                f"group {index} membership changed while splitting",
                context={"expected": len(normalized_ids), "moved": len(moved_rows)},
            )

        # Witnesses driven by the moved canonical alerts follow into the child.
        await db.execute(
            text(
                "DELETE FROM case_dedup_witnesses s "
                "USING case_dedup_witnesses t "
                "WHERE s.tenant_id = :tenant_id AND t.tenant_id = :tenant_id "
                "  AND s.case_id = :parent_id AND t.case_id = :child_id "
                "  AND s.alert_id = t.alert_id"
            ).bindparams(
                tenant_id=tenant_id,
                parent_id=parent_id,
                child_id=child_id,
            )
        )
        await db.execute(
            text(
                "UPDATE case_dedup_witnesses SET case_id = :child_id "
                "WHERE tenant_id = :tenant_id AND case_id = :parent_id "
                "  AND canonical_alert_id = ANY(CAST(:ids AS UUID[]))"
            ).bindparams(
                tenant_id=tenant_id,
                parent_id=parent_id,
                child_id=child_id,
                ids=normalized_ids,
            )
        )

        snapshot = {
            "parent_alert_ids_before": parent_ids,
            "parent_rules_before": dict(parent.get("rules") or {}),
            "child_case_number": child_number,
            "moved_alert_ids": normalized_ids,
            "requested_group_count": len(groups),
            "group_title": title,
        }
        split_id = (
            await db.execute(
                text(
                    "INSERT INTO case_splits ("
                    "  tenant_id, parent_case_id, child_case_id, method, reason, "
                    "  moved_alert_ids, proposal, snapshot, split_by"
                    ") VALUES ("
                    "  :tenant_id, :parent_id, :child_id, :method, :reason, "
                    "  CAST(:ids AS UUID[]), CAST(:proposal AS JSONB), "
                    "  CAST(:snapshot AS JSONB), :actor"
                    ") RETURNING id"
                ).bindparams(
                    tenant_id=tenant_id,
                    parent_id=parent_id,
                    child_id=child_id,
                    method=method,
                    reason=reason,
                    ids=normalized_ids,
                    proposal=json.dumps(dict(group), default=str),
                    snapshot=json.dumps(snapshot, default=str),
                    actor=actor,
                )
            )
        ).scalar_one()
        child_ids, child_distinct, child_occurrences = await recompute_case_rollup(
            db, tenant_id, child_id
        )
        await add_system_note(
            db,
            tenant_id,
            child_id,
            actor,
            f"Created from split of case {parent.get('case_number') or parent_id} with {len(normalized_ids)} alert(s).",
        )
        created.append(
            {
                "child_case_id": child_id,
                "split_id": UUID(str(split_id)),
                "moved_alerts": len(moved_rows),
                "alert_count": child_distinct,
                "occurrence_count": child_occurrences,
                "alert_ids": child_ids,
                "case_number": child_number,
                "title": title,
            }
        )

    parent_ids_after, parent_distinct, parent_occurrences = await recompute_case_rollup(
        db, tenant_id, parent_id
    )
    await add_system_note(
        db,
        tenant_id,
        parent_id,
        actor,
        f"Split {len(created)} group(s) into new child case(s).",
    )
    return {
        "parent_case_id": parent_id,
        "children": created,
        "parent_alert_count": parent_distinct,
        "parent_occurrence_count": parent_occurrences,
        "parent_alert_ids": parent_ids_after,
    }


async def unsplit_case(
    db: AsyncSession,
    *,
    tenant_id: UUID,
    child_id: UUID,
    actor: str,
) -> dict[str, Any]:
    """Restore a child split when its canonical membership is unchanged."""

    split = (
        await db.execute(
            text(
                "SELECT * FROM case_splits "
                "WHERE tenant_id = :tenant_id AND child_case_id = :child_id "
                "  AND undone_at IS NULL FOR UPDATE"
            ).bindparams(tenant_id=tenant_id, child_id=child_id)
        )
    ).mappings().one_or_none()
    if split is None:
        raise CaseOperationError("not_split", "case has no active split transaction")

    parent_id = UUID(str(split["parent_case_id"]))
    locked = await lock_cases(db, tenant_id, [parent_id, child_id])
    parent = locked.get(parent_id)
    child = locked.get(child_id)
    if parent is None or child is None:
        raise CaseOperationError("case_not_found", "split parent or child not found", status_code=404)
    if parent.get("merge_state") != "active":
        raise CaseOperationError("parent_is_merged", "cannot restore into a merge tombstone")
    if child.get("merge_state") != "active":
        raise CaseOperationError("case_is_merged", "cannot unsplit a merge tombstone")

    moved_ids = sorted({str(value) for value in (split.get("moved_alert_ids") or [])})
    child_rows = await canonical_alert_rows(db, tenant_id, child_id, lock=True)
    child_ids = sorted(str(row["id"]) for row in child_rows)
    if child_ids != moved_ids:
        added = sorted(set(child_ids) - set(moved_ids))
        missing = sorted(set(moved_ids) - set(child_ids))
        raise CaseOperationError(
            "unsplit_conflict",
            "child membership changed after the split",
            context={"added_alert_ids": added[:100], "missing_alert_ids": missing[:100]},
        )

    restored = (
        await db.execute(
            text(
                "UPDATE alerts SET case_id = :parent_id, "
                "  attached_via = 'case_split_restore', updated_at = now() "
                "WHERE tenant_id = :tenant_id "
                "  AND id = ANY(CAST(:ids AS UUID[])) "
                "  AND case_id = :child_id "
                "  AND canonical_alert_id IS NULL "
                "  AND funnel_stage IS DISTINCT FROM 'deduplicated' "
                "RETURNING id"
            ).bindparams(
                tenant_id=tenant_id,
                parent_id=parent_id,
                child_id=child_id,
                ids=moved_ids,
            )
        )
    ).scalars().all()
    if len(restored) != len(moved_ids):
        raise CaseOperationError("unsplit_conflict", "split membership changed during restore")

    # Witnesses of the restored canonical alerts move back to the parent.
    await db.execute(
        text(
            "DELETE FROM case_dedup_witnesses s "
            "USING case_dedup_witnesses t "
            "WHERE s.tenant_id = :tenant_id AND t.tenant_id = :tenant_id "
            "  AND s.case_id = :child_id AND t.case_id = :parent_id "
            "  AND s.alert_id = t.alert_id"
        ).bindparams(tenant_id=tenant_id, parent_id=parent_id, child_id=child_id)
    )
    await db.execute(
        text(
            "UPDATE case_dedup_witnesses SET case_id = :parent_id "
            "WHERE tenant_id = :tenant_id AND case_id = :child_id "
            "  AND canonical_alert_id = ANY(CAST(:ids AS UUID[]))"
        ).bindparams(
            tenant_id=tenant_id,
            parent_id=parent_id,
            child_id=child_id,
            ids=moved_ids,
        )
    )

    await db.execute(
        text(
            "UPDATE case_splits SET undone_at = now(), undone_by = :actor "
            "WHERE tenant_id = :tenant_id AND id = :split_id AND undone_at IS NULL"
        ).bindparams(tenant_id=tenant_id, split_id=split["id"], actor=actor)
    )
    child_tags = dict(child.get("tags") or {})
    child_tags["split_undone"] = True
    await db.execute(
        text(
            "UPDATE aisoc_cases SET status = 'closed', tags = CAST(:tags AS JSONB), updated_at = now() "
            "WHERE tenant_id = :tenant_id AND id = :child_id"
        ).bindparams(tenant_id=tenant_id, child_id=child_id, tags=json.dumps(child_tags))
    )

    parent_ids, parent_distinct, parent_occurrences = await recompute_case_rollup(
        db, tenant_id, parent_id
    )
    child_ids_after, _, _ = await recompute_case_rollup(db, tenant_id, child_id)
    await add_system_note(db, tenant_id, parent_id, actor, "A child case split was undone.")
    await add_system_note(db, tenant_id, child_id, actor, "Split undone; canonical alerts restored to parent.")

    return {
        "split_id": UUID(str(split["id"])),
        "parent_case_id": parent_id,
        "child_case_id": child_id,
        "restored_alerts": len(restored),
        "parent_alert_count": parent_distinct,
        "parent_occurrence_count": parent_occurrences,
        "parent_alert_ids": parent_ids,
        "child_alert_ids": child_ids_after,
    }
