"""Local case cards and deterministic merge/split candidate ranking."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.services.case_merge.anchors import event_time_of
from app.services.case_merge.evidence import evaluate_merge_evidence
from app.services.case_merge.metrics import merge_projection, separation, split_projection
from app.services.case_merge.rationale import evidence_hash, merge_rationale, split_rationale
from app.services.case_merge.split import propose_split
from app.services.case_merge.store import canonical_alert_rows_for_cases, membership_revision
from app.services.tkg_evaluation.bundle import normalize_alert

MERGE_CANDIDATE_PAIR_CAP = 1000

_ENTITY_KIND = {
    "hosts": "host",
    "users": "user",
    "ips": "ip",
    "domains": "domain",
    "urls": "url",
    "hashes": "hash",
    "processes": "process",
    "process_guids": "process_guid",
}


@dataclass
class CaseCard:
    id: UUID
    case_number: str | None
    title: str
    severity: str
    status: str
    created_at: datetime
    alert_rows: list[dict[str, Any]] = field(default_factory=list)
    metric_rows: list[dict[str, Any]] = field(default_factory=list)
    entity_support: dict[tuple[str, str], int] = field(default_factory=dict)
    techniques: list[str] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)
    time_first: datetime | None = None
    time_last: datetime | None = None
    revision: str = "sha256:"

    @property
    def label(self) -> str:
        return self.case_number or str(self.id)[:8]

    @property
    def distinct_alerts(self) -> int:
        return len(self.alert_rows)

    @property
    def occurrences(self) -> int:
        return sum(max(1, int(row.get("occurrence_count") or 1)) for row in self.alert_rows)

    def public(self) -> dict[str, Any]:
        return {
            "id": str(self.id),
            "case_number": self.case_number,
            "title": self.title,
            "severity": self.severity,
            "status": self.status,
            "distinct_alerts": self.distinct_alerts,
            "alert_count": self.distinct_alerts,
            "occurrences": self.occurrences,
            "time_first": self.time_first.isoformat() if self.time_first else None,
            "time_last": self.time_last.isoformat() if self.time_last else None,
            "membership_revision": self.revision,
            "rules": self.rules,
            "techniques": self.techniques,
        }


def _entity_support(alerts: list[dict[str, Any]]) -> dict[tuple[str, str], int]:
    support: dict[tuple[str, str], int] = defaultdict(int)
    for alert in alerts:
        per_alert: set[tuple[str, str]] = set()
        for plural, kind in _ENTITY_KIND.items():
            values = alert.get(plural)
            if not isinstance(values, list):
                continue
            for value in values:
                token = str(value).strip()
                if token and token.lower() not in {"unknown", "none", "(nohost)"}:
                    per_alert.add((kind, token.lower()))
        for key in per_alert:
            support[key] += 1
    return dict(support)


def _card_rows(raw_rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    normalized: list[dict[str, Any]] = []
    metrics: list[dict[str, Any]] = []
    for raw in raw_rows:
        item = normalize_alert(raw)
        item["occurrence_count"] = max(1, int(raw.get("occurrence_count") or 1))
        normalized.append(item)
        hosts = item.get("hosts") if isinstance(item.get("hosts"), list) else []
        metrics.append(
            {
                "id": str(raw["id"]),
                "rule_name": item.get("rule") or raw.get("rule_name") or "(none)",
                "host": str(hosts[0]).lower() if hosts else "(nohost)",
                "time": item.get("time"),
                "occurrence_count": item["occurrence_count"],
            }
        )
    return normalized, metrics


async def load_case_cards(
    db: AsyncSession,
    tenant_id: UUID,
    *,
    case_id: UUID | None = None,
    case_ids: list[UUID] | None = None,
    limit: int = 200,
) -> dict[UUID, CaseCard]:
    """Load active cards and their canonical alerts in tenant-scoped queries."""

    if case_ids:
        case_filter = " AND c.id = ANY(CAST(:case_ids AS UUID[]))"
        parameters: dict[str, Any] = {
            "tenant_id": tenant_id,
            "limit": limit,
            "case_ids": [str(value) for value in case_ids],
        }
    else:
        case_filter = "" if case_id is None else " AND c.id = :case_id"
        parameters = {"tenant_id": tenant_id, "limit": limit}
        if case_id is not None:
            parameters["case_id"] = case_id
    rows = (
        await db.execute(
            text(
                "SELECT c.id, c.case_number, c.title, c.severity, c.status, c.created_at "
                "FROM aisoc_cases c "
                "WHERE c.tenant_id = :tenant_id "
                "  AND COALESCE(c.merge_state, 'active') = 'active'"
                f"{case_filter} "
                "ORDER BY c.created_at DESC, c.id LIMIT :limit"
            ).bindparams(**parameters)
        )
    ).mappings().all()
    if not rows:
        return {}

    alert_rows = await canonical_alert_rows_for_cases(db, tenant_id, [UUID(str(row["id"])) for row in rows])
    by_case: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in alert_rows:
        by_case[str(row.get("case_id") or "")].append(dict(row))
        if row.get("case_id") is None:
            by_case[""].append(dict(row))

    # SQLAlchemy's selected alert columns do not currently include case_id in the
    # shared projection, so derive ownership from the raw query if absent.
    if any(str(row.get("case_id") or "") == "" for row in alert_rows):
        ownership = (
            await db.execute(
                text(
                    "SELECT id::text AS alert_id, case_id::text AS case_id FROM alerts "
                    "WHERE tenant_id = :tenant_id "
                    "  AND id = ANY(CAST(:ids AS UUID[]))"
                ).bindparams(
                    tenant_id=tenant_id,
                    ids=[str(row["id"]) for row in alert_rows],
                )
            )
        ).mappings().all()
        owner_by_alert = {str(row["alert_id"]): str(row["case_id"]) for row in ownership}
        by_case = defaultdict(list)
        for row in alert_rows:
            by_case[owner_by_alert.get(str(row["id"]), "")].append(dict(row))

    cards: dict[UUID, CaseCard] = {}
    for row in rows:
        raw = by_case.get(str(row["id"]), [])
        normalized, metric_rows = _card_rows(raw)
        support = _entity_support(normalized)
        times = [event_time_of(item) for item in raw] if raw else []
        real_times = [value for value in times if value.year > 1]
        cards[UUID(str(row["id"]))] = CaseCard(
            id=UUID(str(row["id"])),
            case_number=str(row["case_number"]) if row.get("case_number") else None,
            title=str(row.get("title") or ""),
            severity=str(row.get("severity") or "medium"),
            status=str(row.get("status") or "new"),
            created_at=row.get("created_at") or datetime.min.replace(tzinfo=UTC),
            alert_rows=normalized,
            metric_rows=metric_rows,
            entity_support=support,
            techniques=sorted(
                {
                    str(technique)
                    for alert in normalized
                    for technique in (alert.get("techniques") or [])
                    if str(technique)
                }
            ),
            rules=sorted(
                {
                    str(alert.get("rule") or "")
                    for alert in normalized
                    if str(alert.get("rule") or "")
                }
            ),
            time_first=min(real_times) if real_times else None,
            time_last=max(real_times) if real_times else None,
            revision=membership_revision([str(raw_alert["id"]) for raw_alert in raw]),
        )
    return cards


def shared_entities(left: CaseCard, right: CaseCard) -> list[dict[str, Any]]:
    shared: list[dict[str, Any]] = []
    for kind, value in sorted(set(left.entity_support) & set(right.entity_support)):
        shared.append(
            {
                "kind": kind,
                "value": value,
                "alerts_left": left.entity_support[(kind, value)],
                "alerts_right": right.entity_support[(kind, value)],
            }
        )
    shared.sort(key=lambda item: -(item["alerts_left"] + item["alerts_right"]))
    return shared


def temporal_gap_hours(left: CaseCard, right: CaseCard) -> float | None:
    if left.time_first is None or left.time_last is None or right.time_first is None or right.time_last is None:
        return None
    if max(left.time_first, right.time_first) <= min(left.time_last, right.time_last):
        return 0.0
    if left.time_last < right.time_first:
        return (right.time_first - left.time_last).total_seconds() / 3600
    return (left.time_first - right.time_last).total_seconds() / 3600


def _event_seconds(value: Any) -> float | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.timestamp()


def nearest_event_gap_seconds(left: CaseCard, right: CaseCard) -> int | None:
    left_times = sorted(
        {
            seconds
            for alert in left.alert_rows
            if (seconds := _event_seconds(alert.get("time"))) is not None
        }
    )
    right_times = sorted(
        {
            seconds
            for alert in right.alert_rows
            if (seconds := _event_seconds(alert.get("time"))) is not None
        }
    )
    if not left_times or not right_times:
        return None

    left_index = 0
    right_index = 0
    nearest: int | None = None
    while left_index < len(left_times) and right_index < len(right_times):
        gap = int(abs(left_times[left_index] - right_times[right_index]))
        nearest = gap if nearest is None else min(nearest, gap)
        if left_times[left_index] <= right_times[right_index]:
            left_index += 1
        else:
            right_index += 1
    return nearest


def nearest_event_temporal_score(left_times: list[str], right_times: list[str]) -> float:
    left_seconds = sorted({value for item in left_times if (value := _event_seconds(item)) is not None})
    right_seconds = sorted({value for item in right_times if (value := _event_seconds(item)) is not None})
    if not left_seconds or not right_seconds:
        return 0.0

    left_index = 0
    right_index = 0
    nearest: int | None = None
    while left_index < len(left_seconds) and right_index < len(right_seconds):
        gap = int(abs(left_seconds[left_index] - right_seconds[right_index]))
        nearest = gap if nearest is None else min(nearest, gap)
        if left_seconds[left_index] <= right_seconds[right_index]:
            left_index += 1
        else:
            right_index += 1

    if nearest is None:
        return 0.0
    if nearest <= 30 * 60:
        return 1.0
    if nearest <= 6 * 60 * 60:
        return 0.5
    return 0.0


def _jaccard(left: set[str], right: set[str]) -> float:
    union = left | right
    return len(left & right) / len(union) if union else 0.0


def local_merge_score(left: CaseCard, right: CaseCard) -> tuple[dict[str, Any], list[dict[str, str]]]:
    shared = shared_entities(left, right)
    evidence = evaluate_merge_evidence(
        shared,
        techniques=(left.techniques + right.techniques),
    )
    entity_overlap = evidence.corroborated_entity_overlap

    nearest_gap = nearest_event_gap_seconds(left, right)
    if nearest_gap is not None and nearest_gap <= 30 * 60:
        temporal = 1.0
    elif nearest_gap is not None and nearest_gap <= 6 * 60 * 60:
        temporal = 0.5
    else:
        temporal = 0.0

    technique_continuity = _jaccard(set(left.techniques), set(right.techniques))
    rule_family = _jaccard(set(left.rules), set(right.rules))
    conflicts: list[dict[str, str]] = []
    penalty = 0.0
    if shared and {item["kind"] for item in shared} == {"host"}:
        penalty = -0.15
        conflicts.append(
            {
                "code": "host_only_overlap",
                "detail": "the only shared entity is a host; no graph path is available in local mode",
            }
        )
    if not evidence.eligible:
        conflicts.append(
            {
                "code": evidence.eligibility.value,
                "detail": "family-aware merge eligibility rejected automatic promotion",
            }
        )

    components = {
        "entity_overlap": round(entity_overlap, 3),
        "temporal_continuity": temporal,
        "graph_path": 0.0,
        "technique_continuity": round(technique_continuity, 3),
        "rule_family": round(rule_family, 3),
        "conflict_penalty": penalty,
    }
    raw_total = 100 * max(
        0.0,
        min(
            1.0,
            0.30 * entity_overlap
            + 0.25 * temporal
            + 0.15 * technique_continuity
            + 0.10 * rule_family
            + penalty,
        ),
    )
    raw_total = round(raw_total, 1)
    actionable_total = raw_total if evidence.eligible else min(raw_total, 44.9)
    actionable_total = round(actionable_total, 1)

    score = {
        "total": raw_total,
        "raw_total": raw_total,
        "actionable_total": actionable_total,
        "eligible": evidence.eligible,
        "eligibility": evidence.eligibility.value,
        "positive_families": [family.value for family in evidence.positive_families],
        "nearest_event_gap_seconds": nearest_gap,
        "components": components,
    }
    return score, conflicts


def _candidate_payload(left: CaseCard, right: CaseCard) -> dict[str, Any]:
    score, conflicts = local_merge_score(left, right)
    shared = shared_entities(left, right)
    changes = merge_projection(left.metric_rows, right.metric_rows)
    evidence_mode = "local"
    rationale = merge_rationale(
        left={"label": left.label, "alerts": left.distinct_alerts},
        right={"label": right.label, "alerts": right.distinct_alerts},
        shared_entities=shared,
        graph_links=[],
        conflicts=conflicts,
        score_changes=changes,
        evidence_mode=evidence_mode,
    )
    meta_evidence = {
        "left": left.public(),
        "right": right.public(),
        "shared_entities": shared,
        "score_changes": changes,
        "evidence_mode": evidence_mode,
    }
    return {
        "candidate_id": f"merge:{left.id}:{right.id}",
        "pair_id": f"{left.id}:{right.id}",
        "action": "merge",
        "left": left.public(),
        "right": right.public(),
        "score": score,
        "verdict": "hold" if score["actionable_total"] >= 45 else "reject",
        "confidence": round(min(0.69, max(0.15, score["actionable_total"] / 100)), 3),
        "rationale": rationale,
        "rationale_source": "template",
        "rationale_meta": {
            "model": None,
            "prompt_version": "case-merge-rationale/v1",
            "evidence_hash": evidence_hash(meta_evidence),
            "fallback_reason": "tkg_not_consulted",
        },
        "score_changes": changes,
        "shared_entities": shared,
        "graph_links": [],
        "conflicts": conflicts,
        "data_quality": {
            "evidence_mode": evidence_mode,
            "tkg_available": False,
            "alerts_total": left.distinct_alerts + right.distinct_alerts,
            "alerts_sampled": left.distinct_alerts + right.distinct_alerts,
            "alerts_resolved": 0,
            "alerts_missing": left.distinct_alerts + right.distinct_alerts,
        },
        "review_required": True,
    }


async def _dismissed_pairs(db: AsyncSession, tenant_id: UUID) -> set[tuple[str, str]]:
    rows = (
        await db.execute(
            text(
                "SELECT left_case_id, right_case_id FROM case_merge_dismissals "
                "WHERE tenant_id = :tenant_id AND expires_at > now()"
            ).bindparams(tenant_id=tenant_id)
        )
    ).mappings().all()
    return {
        tuple(sorted((str(row["left_case_id"]), str(row["right_case_id"]))))
        for row in rows
    }


async def list_merge_candidates(
    db: AsyncSession,
    *,
    tenant_id: UUID,
    case_id: UUID | None = None,
    include_closed: bool = False,
    limit: int = 50,
    min_score: float = 45,
) -> dict[str, Any]:
    dismissed = await _dismissed_pairs(db, tenant_id)

    case_filter = ""
    if case_id is not None:
        case_filter = (
            "AND (ce1.case_id = CAST(:case_id AS UUID) "
            "OR ce2.case_id = CAST(:case_id AS UUID))"
        )

    status_filter = "AND COALESCE(c1.status, 'new') NOT IN ('closed', 'merged', 'archived', 'deleted') AND COALESCE(c2.status, 'new') NOT IN ('closed', 'merged', 'archived', 'deleted')"
    if include_closed:
        status_filter = "AND COALESCE(c1.status, 'new') NOT IN ('merged', 'archived', 'deleted') AND COALESCE(c2.status, 'new') NOT IN ('merged', 'archived', 'deleted')"

    pair_params: dict[str, Any] = {
        "tenant_id": tenant_id,
        "candidate_pair_limit": MERGE_CANDIDATE_PAIR_CAP + 1,
    }
    if case_id is not None:
        pair_params["case_id"] = case_id

    pair_result = await db.execute(
        text(
            f"""
            SELECT ce1.case_id AS left_case_id,
                   ce2.case_id AS right_case_id,
                   count(DISTINCT (ce1.entity_type || ':' || ce1.normalized_value)) AS shared_value_count
              FROM case_entities ce1
              JOIN case_entities ce2
                ON ce2.tenant_id = ce1.tenant_id
               AND ce2.entity_type = ce1.entity_type
               AND ce2.normalized_value = ce1.normalized_value
               AND ce2.case_id > ce1.case_id
              JOIN aisoc_cases c1
                ON c1.id = ce1.case_id AND c1.tenant_id = ce1.tenant_id
              JOIN aisoc_cases c2
                ON c2.id = ce2.case_id AND c2.tenant_id = ce2.tenant_id
             WHERE ce1.tenant_id = :tenant_id
               AND COALESCE(c1.merge_state, 'active') = 'active'
               AND COALESCE(c2.merge_state, 'active') = 'active'
               {status_filter}
               {case_filter}
             GROUP BY ce1.case_id, ce2.case_id
             ORDER BY shared_value_count DESC
             LIMIT :candidate_pair_limit
            """
        ).bindparams(**pair_params)
    )
    pair_rows = pair_result.mappings().all()
    truncated = len(pair_rows) > MERGE_CANDIDATE_PAIR_CAP
    pair_rows = pair_rows[:MERGE_CANDIDATE_PAIR_CAP]

    selected_ids = sorted(
        {UUID(str(row["left_case_id"])) for row in pair_rows}
        | {UUID(str(row["right_case_id"])) for row in pair_rows}
    )
    cards = await load_case_cards(
        db,
        tenant_id,
        case_ids=selected_ids,
        limit=max(1, len(selected_ids)),
    )

    if case_id is not None and case_id not in cards:
        from app.services.case_merge.errors import CaseOperationError

        raise CaseOperationError("case_not_found", "case not found or not active", status_code=404)

    pairs: list[tuple[CaseCard, CaseCard]] = []
    for row in pair_rows:
        left = cards.get(UUID(str(row["left_case_id"])))
        right = cards.get(UUID(str(row["right_case_id"])))
        if left is not None and right is not None:
            pairs.append((left, right))

    candidates: list[dict[str, Any]] = []
    no_shared = 0
    ineligible_count = 0
    dismissed_count = 0
    below_threshold = 0
    for left, right in pairs:
        key = tuple(sorted((str(left.id), str(right.id))))
        if key in dismissed:
            dismissed_count += 1
            continue
        if not shared_entities(left, right):
            no_shared += 1
            continue
        # Prefer merging a newer case into an older target case.
        source, target = (left, right) if left.created_at >= right.created_at else (right, left)
        candidate = _candidate_payload(source, target)
        if not bool(candidate["score"]["eligible"]):
            ineligible_count += 1
        if float(candidate["score"]["actionable_total"]) < min_score:
            below_threshold += 1
            continue
        candidates.append(candidate)

    candidates.sort(
        key=lambda item: (
            -float(item["score"]["actionable_total"]),
            str(item["left"]["id"]),
            str(item["right"]["id"]),
        )
    )
    for rank, candidate in enumerate(candidates[:limit], start=1):
        candidate["rank"] = rank
    return {
        "items": candidates[:limit],
        "next_cursor": None,
        "not_shown": {
            "below_threshold": below_threshold,
            "ineligible": ineligible_count,
            "candidate_pair_count": len(pair_rows),
            "candidate_pair_cap": MERGE_CANDIDATE_PAIR_CAP,
            "truncated": truncated,
            "dismissed": dismissed_count,
            "no_shared_entity": no_shared,
        },
    }


async def merge_suggestions(
    db: AsyncSession,
    *,
    tenant_id: UUID,
    case_id: UUID,
    limit: int = 3,
) -> dict[str, Any]:
    result = await list_merge_candidates(
        db,
        tenant_id=tenant_id,
        case_id=case_id,
        limit=limit,
        min_score=0,
    )
    return {
        "schema_version": "aisoc.case-action-suggestions.v1",
        "case_id": str(case_id),
        "action": "merge",
        "engine": {"name": "aisoc.case-merge", "version": 1, "tkg_available": False},
        "candidates": result["items"],
        "not_shown": result["not_shown"],
        "review_required": True,
    }


async def split_suggestions(
    db: AsyncSession,
    *,
    tenant_id: UUID,
    case_id: UUID,
    limit: int = 2,
) -> dict[str, Any]:
    cards = await load_case_cards(db, tenant_id, case_id=case_id, limit=1)
    card = cards.get(case_id)
    if card is None:
        from app.services.case_merge.errors import CaseOperationError

        raise CaseOperationError("case_not_found", "case not found or not active", status_code=404)
    proposal = await propose_split(db, tenant_id=tenant_id, case_id=case_id, max_groups=5)
    groups = list(proposal.get("groups") or [])
    if len(groups) < 2:
        return {
            "schema_version": "aisoc.case-action-suggestions.v1",
            "case_id": str(case_id),
            "action": "split",
            "engine": {"name": "aisoc.case-split", "version": 1, "tkg_available": False},
            "candidates": [],
            "not_shown": {"below_threshold": 0, "insufficient_groups": 1},
            "review_required": True,
        }

    row_by_id = {str(row["id"]): row for row in card.metric_rows}
    group_rows = [
        [row_by_id[alert_id] for alert_id in group.get("alert_ids") or [] if alert_id in row_by_id]
        for group in groups
    ]
    alternatives: list[list[int]] = []
    largest = max(range(len(group_rows)), key=lambda index: len(group_rows[index]))
    alternatives.append([index for index in range(len(group_rows)) if index != largest])
    alternatives.append([largest])
    if len(group_rows) >= 3:
        alternatives.append([largest, (largest + 1) % len(group_rows)])

    candidates: list[dict[str, Any]] = []
    seen: set[tuple[str, ...]] = set()
    for selected_indexes in alternatives:
        moved_groups = [group_rows[index] for index in selected_indexes if group_rows[index]]
        moved_ids = tuple(
            sorted(str(row["id"]) for selected in moved_groups for row in selected)
        )
        if not moved_ids or moved_ids in seen or len(moved_ids) >= card.distinct_alerts:
            continue
        seen.add(moved_ids)
        changes = split_projection(card.metric_rows, moved_groups)
        remaining_groups = [
            group_rows[index]
            for index in range(len(group_rows))
            if index not in selected_indexes and group_rows[index]
        ]
        members = [*moved_groups, *remaining_groups]
        separation_score = separation(members)
        moved_public_groups = [groups[index] for index in selected_indexes]
        score_total = round(
            100
            * (
                0.5 * (1.0 - separation_score)
                + 0.3 * float(changes["after"]["cohesion"])
                + 0.2 * min(1.0, len(moved_public_groups) / max(1, len(groups)))
            ),
            1,
        )
        rationale = split_rationale(
            group_labels=[str(group.get("label") or group.get("group_id")) for group in moved_public_groups],
            score_changes=changes,
            separation_score=separation_score,
            evidence_mode="local",
        )
        evidence = {
            "groups": moved_public_groups,
            "score_changes": changes,
            "separation": separation_score,
            "evidence_mode": "local",
        }
        candidates.append(
            {
                "candidate_id": f"split:{case_id}:{len(candidates) + 1}",
                "action": "split",
                "verdict": "split" if score_total >= 60 else "hold",
                "score": {
                    "total": score_total,
                    "components": {
                        "separation": round(1.0 - separation_score, 4),
                        "cohesion": float(changes["after"]["cohesion"]),
                        "size_balance": round(min(1.0, len(moved_public_groups) / len(groups)), 4),
                    },
                },
                "groups": moved_public_groups,
                "rationale": rationale,
                "rationale_source": "template",
                "rationale_meta": {
                    "model": None,
                    "prompt_version": "case-split-rationale/v1",
                    "evidence_hash": evidence_hash(evidence),
                    "fallback_reason": "tkg_not_consulted",
                },
                "score_changes": changes,
                "separating_factors": [
                    {
                        "kind": "rule_host_cluster",
                        "value": str(group.get("label") or ""),
                        "left": int(group.get("alert_count") or 0),
                        "right": max(0, card.distinct_alerts - int(group.get("alert_count") or 0)),
                    }
                    for group in moved_public_groups
                ],
                "data_quality": {
                    "evidence_mode": "local",
                    "tkg_available": False,
                    "alerts_total": card.distinct_alerts,
                    "alerts_sampled": card.distinct_alerts,
                },
                "review_required": True,
            }
        )

    candidates.sort(key=lambda item: -float(item["score"]["total"]))
    for rank, candidate in enumerate(candidates[:limit], start=1):
        candidate["rank"] = rank
    return {
        "schema_version": "aisoc.case-action-suggestions.v1",
        "case_id": str(case_id),
        "action": "split",
        "engine": {"name": "aisoc.case-split", "version": 1, "tkg_available": False},
        "candidates": candidates[:limit],
        "not_shown": {
            "below_threshold": max(0, len(candidates) - limit),
            "insufficient_groups": 0,
        },
        "review_required": True,
    }
