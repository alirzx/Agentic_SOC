"""Bounded active-Case anchor lookup and single-alert attachment policy."""

from __future__ import annotations

import json
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from app._vendor.correlation_core import (
    EvidenceFamily,
    classify_evidence_families,
)
from app.core.config import settings
from app.normalizer.extract_keys import Key
from app.safe_db import safe_fetch
from app.services.observations import Observation
from app.services.scoring import TenantGraph, score_pair


class AttachTier(StrEnum):
    STRONG = "strong"
    WEAK = "weak"
    AMBIGUOUS = "ambiguous"
    NONE = "none"


@dataclass(frozen=True)
class CaseCandidate:
    case_id: uuid.UUID
    score: int
    l1: int
    l2: int
    l3: int
    shared_tokens: tuple[str, ...]
    evidence_groups: tuple[str, ...]
    anchor_observation_keys: tuple[str, ...]
    age_seconds: int | None
    veto: str | None


@dataclass(frozen=True)
class CaseAnchor:
    case_id: uuid.UUID
    observation: Observation


def _json_list(value: Any) -> list[Any]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (TypeError, ValueError):
            return []
    return list(value) if isinstance(value, (list, tuple, set)) else []


def _json_map(value: Any) -> dict[str, Any]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (TypeError, ValueError):
            return {}
    return dict(value) if isinstance(value, Mapping) else {}


def _keys_from_row(row: Mapping[str, Any]) -> list[Key]:
    weights = {
        str(token): int(weight)
        for token, weight in _json_map(row.get("token_weights")).items()
        if isinstance(weight, (int, str)) and str(weight).lstrip("-").isdigit()
    }
    keys: list[Key] = []
    for raw_token in _json_list(row.get("tokens")):
        token = str(raw_token)
        kind, separator, remainder = token.partition(":")
        if not separator:
            continue
        scope: str | None = None
        value = remainder
        if "|" in remainder:
            scope, value = remainder.split("|", 1)
        keys.append(Key(kind=kind, value=value, weight=weights.get(token, 1), scope=scope))
    return keys


def _row_datetime(row: Mapping[str, Any], field: str) -> datetime | None:
    value = row.get(field)
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    return None


def observation_from_row(row: Mapping[str, Any]) -> Observation:
    """Reconstruct an anchor with the exact persisted token weights."""
    return Observation(
        key=str(row["observation_key"]),
        alert_ids=[str(value) for value in _json_list(row.get("alert_ids"))],
        keys=_keys_from_row(row),
        hosts=[str(value) for value in _json_list(row.get("hosts"))],
        users=[str(value) for value in _json_list(row.get("users"))],
        ips=[str(value) for value in _json_list(row.get("ips"))],
        domains=[str(value) for value in _json_list(row.get("domains"))],
        hashes=[str(value) for value in _json_list(row.get("hashes"))],
        process_guids=[str(value) for value in _json_list(row.get("process_guids"))],
        techniques=[str(value) for value in _json_list(row.get("techniques"))],
        stories=[str(value) for value in _json_list(row.get("stories"))],
        kill_chain=[str(value) for value in _json_list(row.get("kill_chain"))],
        role=str(row.get("role") or "general:intrusion"),
        rule_names=[],
        first_seen=_row_datetime(row, "first_seen"),
        last_seen=_row_datetime(row, "last_seen"),
        time_quality=str(row.get("time_quality") or "alert_time_fallback"),
        normalizer_version=str(row.get("normalizer_version") or ""),
        catalog_version=str(row.get("catalog_version") or ""),
        role_family=str(row.get("role_family") or ""),
        role_detail=str(row.get("role_detail") or ""),
        c2_family=str(row.get("c2_family") or ""),
    )


def _pair_token_weights(
    left: Observation,
    right: Observation,
    shared_tokens: Sequence[str],
) -> dict[str, int]:
    shared = frozenset(shared_tokens)
    weights: dict[str, int] = {}
    for observation in (left, right):
        for key in observation.keys:
            if key.token in shared:
                weights[key.token] = max(weights.get(key.token, 0), int(key.weight))
    return weights


def evidence_groups(
    shared_tokens: Sequence[str],
    *,
    techniques: Sequence[str] = (),
    resolved_asset_tokens: frozenset[str] = frozenset(),
    token_weights: Mapping[str, int] | None = None,
) -> tuple[str, ...]:
    tokens = list(shared_tokens)
    weights = dict(token_weights or {})
    for technique in techniques:
        if not technique:
            continue
        token = f"technique:{technique}"
        tokens.append(token)
        weights.setdefault(token, 2)
    result = classify_evidence_families(
        tuple(dict.fromkeys(tokens)),
        token_weights=weights,
        resolved_asset_tokens=resolved_asset_tokens,
    )
    return tuple(family.value for family in result.positive_families)


def _anchor_age_seconds(new: Observation, anchor: Observation) -> int | None:
    new_time = new.last_seen or new.first_seen
    anchor_time = anchor.last_seen or anchor.first_seen
    if new_time is None or anchor_time is None:
        return None
    return max(0, int(abs((new_time - anchor_time).total_seconds())))


def classify_attach(
    candidates: Sequence[CaseCandidate],
    *,
    threshold: int,
    min_evidence_groups: int,
    ambiguity_margin: int,
) -> tuple[AttachTier, CaseCandidate | None]:
    eligible = sorted(
        (candidate for candidate in candidates if candidate.veto is None),
        key=lambda item: (-item.score, item.case_id.hex),
    )
    if not eligible:
        return AttachTier.NONE, None

    winner = eligible[0]
    if len(eligible) > 1 and winner.score - eligible[1].score < ambiguity_margin:
        return AttachTier.AMBIGUOUS, None
    if winner.score < settings.theta:
        return AttachTier.NONE, None
    evidence_family_names = set(winner.evidence_groups)
    corroborating_families = evidence_family_names & {
        EvidenceFamily.PROCESS.value,
        EvidenceFamily.NETWORK.value,
        EvidenceFamily.TECHNIQUE.value,
    }
    if (
        winner.score < threshold
        or len(winner.evidence_groups) < min_evidence_groups
        or not corroborating_families
    ):
        return AttachTier.WEAK, winner

    if winner.age_seconds is not None:
        age_days = winner.age_seconds / 86400
        if age_days > settings.attach_age_tier_2_days:
            return AttachTier.WEAK, winner
        if age_days > settings.attach_age_tier_1_days:
            durable_groups = set(winner.evidence_groups) - {"host"}
            if not durable_groups:
                return AttachTier.WEAK, winner

    return AttachTier.STRONG, winner


async def find_active_case_candidates(
    pool: Any,
    tenant_id: uuid.UUID,
    observation: Observation,
    *,
    max_candidates: int,
    max_anchors_per_case: int,
) -> list[CaseCandidate]:
    """Load only indexed, open, non-merged Case anchors and score them."""
    tokens = sorted(observation.tokens)
    if not tokens or max_candidates <= 0 or max_anchors_per_case <= 0:
        return []

    rows = await safe_fetch(
        pool,
        """
        WITH matched_observations AS (
            SELECT observation_key, count(DISTINCT token) AS token_matches
              FROM correlation_observation_token_index
             WHERE tenant_id = $1
               AND token = ANY($2::TEXT[])
             GROUP BY observation_key
        ), selected_cases AS (
            SELECT members.case_id,
                   sum(matched.token_matches)::INTEGER AS token_matches
              FROM matched_observations matched
              JOIN case_observation_members members
                ON members.tenant_id = $1
               AND members.observation_key = matched.observation_key
              JOIN aisoc_cases cases
                ON cases.tenant_id = members.tenant_id
               AND cases.id = members.case_id
             WHERE cases.created_by = 'correlation-engine'
               AND cases.status NOT IN ('resolved', 'closed')
               AND cases.merge_state = 'active'
               AND cases.merged_into_case_id IS NULL
             GROUP BY members.case_id
             ORDER BY token_matches DESC, members.case_id
             LIMIT $3
        ), ranked_anchors AS (
            SELECT members.case_id,
                   observations.*,
                   row_number() OVER (
                       PARTITION BY members.case_id
                       ORDER BY observations.last_seen DESC NULLS LAST,
                                observations.observation_key
                   ) AS anchor_rank
              FROM selected_cases selected
              JOIN case_observation_members members
                ON members.tenant_id = $1
               AND members.case_id = selected.case_id
              JOIN correlation_observations observations
                ON observations.tenant_id = members.tenant_id
               AND observations.observation_key = members.observation_key
        )
        SELECT case_id, observation_key, alert_ids, role, techniques, hosts,
               users, ips, domains, hashes, process_guids, first_seen, last_seen,
               time_quality, normalizer_version, tokens, token_weights, stories,
               kill_chain, catalog_version, role_family, role_detail, c2_family
          FROM ranked_anchors
         WHERE anchor_rank <= $4
         ORDER BY case_id, anchor_rank
        """,
        tenant_id,
        tokens,
        max_candidates,
        max_anchors_per_case,
        operation_name="load_active_case_anchors",
    )

    anchors = [
        CaseAnchor(case_id=row["case_id"], observation=observation_from_row(row))
        for row in rows
    ]
    if not anchors:
        return []

    graph = TenantGraph(
        [observation, *(anchor.observation for anchor in anchors)],
        hub_host_absolute=settings.local_hub_absolute,
        hub_host_ratio=settings.local_hub_ratio,
        hub_host_min_observations=settings.local_hub_min_observations,
    )
    best: dict[uuid.UUID, CaseCandidate] = {}
    for anchor in anchors:
        resolved_assets = frozenset(
            {
                *(f"host:{value}" for value in [*observation.hosts, *anchor.observation.hosts]),
                *(f"domain:{value}" for value in [*observation.domains, *anchor.observation.domains]),
            }
        )
        pair = score_pair(
            observation,
            anchor.observation,
            graph=graph,
            resolved_asset_tokens=resolved_assets,
        )
        candidate = CaseCandidate(
            case_id=anchor.case_id,
            score=pair.total,
            l1=pair.l1,
            l2=pair.l2,
            l3=pair.l3,
            shared_tokens=pair.shared,
            evidence_groups=evidence_groups(
                pair.shared,
                techniques=(observation.techniques + anchor.observation.techniques),
                resolved_asset_tokens=resolved_assets,
                token_weights=_pair_token_weights(
                    observation,
                    anchor.observation,
                    pair.shared,
                ),
            ),
            anchor_observation_keys=(anchor.observation.key,),
            age_seconds=_anchor_age_seconds(observation, anchor.observation),
            veto=pair.veto,
        )
        current = best.get(anchor.case_id)
        if current is None or (candidate.veto is None, candidate.score) > (
            current.veto is None,
            current.score,
        ):
            best[anchor.case_id] = candidate

    return sorted(best.values(), key=lambda item: (-item.score, item.case_id.hex))
