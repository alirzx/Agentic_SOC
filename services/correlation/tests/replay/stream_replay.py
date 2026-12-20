"""Deterministic replay helpers for streaming active-case scenarios."""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass

from app.services.active_case_candidates import (
    AttachTier,
    CaseCandidate,
    classify_attach,
    evidence_groups,
)
from app.services.observations import Observation
from app.services.scoring import TenantGraph, score_pair


@dataclass(frozen=True)
class ReplayCase:
    case_id: uuid.UUID
    anchors: tuple[Observation, ...]


@dataclass(frozen=True)
class ReplayResult:
    tier: AttachTier
    winner: CaseCandidate | None
    candidates: tuple[CaseCandidate, ...]


def evaluate_stream_replay(
    observation: Observation,
    cases: Sequence[ReplayCase],
    *,
    threshold: int = 4,
    min_evidence_groups: int = 2,
    ambiguity_margin: int = 2,
) -> ReplayResult:
    """Score one replayed observation through the production scorer and policy."""
    all_observations = [observation]
    for replay_case in cases:
        all_observations.extend(replay_case.anchors)
    graph = TenantGraph(all_observations)
    candidates: list[CaseCandidate] = []

    for replay_case in cases:
        best: CaseCandidate | None = None
        for anchor in replay_case.anchors:
            pair = score_pair(observation, anchor, graph=graph)
            if observation.first_seen and anchor.last_seen:
                age_seconds = max(
                    0,
                    int(abs((observation.first_seen - anchor.last_seen).total_seconds())),
                )
            else:
                age_seconds = None
            resolved_assets = frozenset(
                {
                    *(f"host:{host}" for host in [*observation.hosts, *anchor.hosts]),
                    *(f"domain:{domain}" for domain in [*observation.domains, *anchor.domains]),
                }
            )
            candidate = CaseCandidate(
                case_id=replay_case.case_id,
                score=pair.total,
                l1=pair.l1,
                l2=pair.l2,
                l3=pair.l3,
                shared_tokens=pair.shared,
                evidence_groups=evidence_groups(
                    pair.shared,
                    techniques=(observation.techniques + anchor.techniques),
                    resolved_asset_tokens=resolved_assets,
                    token_weights={
                        key.token: max(
                            int(key.weight),
                            max(
                                (
                                    int(other_key.weight)
                                    for other_key in anchor.keys
                                    if other_key.token == key.token
                                ),
                                default=0,
                            ),
                        )
                        for key in observation.keys
                        if key.token in pair.shared
                    }
                    | {
                        key.token: max(
                            int(key.weight),
                            max(
                                (
                                    int(other_key.weight)
                                    for other_key in observation.keys
                                    if other_key.token == key.token
                                ),
                                default=0,
                            ),
                        )
                        for key in anchor.keys
                        if key.token in pair.shared
                    },
                ),
                anchor_observation_keys=(anchor.key,),
                age_seconds=age_seconds,
                veto=pair.veto,
            )
            if best is None or (candidate.veto is None, candidate.score) > (
                best.veto is None,
                best.score,
            ):
                best = candidate
        if best is not None:
            candidates.append(best)

    candidates.sort(key=lambda item: (-item.score, item.case_id.hex))
    tier, winner = classify_attach(
        candidates,
        threshold=threshold,
        min_evidence_groups=min_evidence_groups,
        ambiguity_margin=ambiguity_margin,
    )
    return ReplayResult(tier=tier, winner=winner, candidates=tuple(candidates))
