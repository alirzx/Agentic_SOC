"""Typed candidate evidence shared by local scoring and optional Neo4j reads."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from app.services.observations import Observation
    from app.services.scoring import PairScore


@dataclass(frozen=True)
class GraphPathEvidence:
    left: str
    right: str
    pivot: str
    left_relation: str
    left_entity: str
    right_relation: str
    right_entity: str
    left_version: str
    right_version: str
    pivot_version: str
    left_first_seen: datetime | None = None
    right_first_seen: datetime | None = None
    pivot_first_seen: datetime | None = None
    source: Literal["neo4j"] = "neo4j"

    @property
    def pair(self) -> tuple[str, str]:
        return tuple(sorted((self.left, self.right)))


def _parse_graph_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if value in (None, "", "null"):
        return None
    try:
        parsed = datetime.fromisoformat(
            str(value).replace("Z", "+00:00").replace(" ", "T", 1)
        )
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


@dataclass
class CandidateSet:
    pairs: set[tuple[str, str]] = field(default_factory=set)
    paths: dict[tuple[str, str], tuple[GraphPathEvidence, ...]] = field(default_factory=dict)
    truncated: bool = False
    fallback_reason: str | None = None

    @classmethod
    def empty(cls, *, fallback_reason: str | None = None) -> CandidateSet:
        return cls(fallback_reason=fallback_reason)

    def add_path(self, evidence: GraphPathEvidence) -> None:
        pair = evidence.pair
        self.pairs.add(pair)
        self.paths[pair] = (*self.paths.get(pair, ()), evidence)

    @classmethod
    def from_neo4j_rows(
        cls,
        rows: list[dict[str, Any]],
        *,
        truncated: bool = False,
    ) -> CandidateSet:
        result = cls(truncated=truncated)
        for row in rows:
            result.add_path(
                GraphPathEvidence(
                    left=str(row["left_id"]),
                    right=str(row["right_id"]),
                    pivot=str(row["pivot_id"]),
                    left_relation=str(row["left_relation"]),
                    left_entity=str(row["left_entity"]),
                    right_relation=str(row["right_relation"]),
                    right_entity=str(row["right_entity"]),
                    left_version=str(row.get("left_version") or ""),
                    right_version=str(row.get("right_version") or ""),
                    pivot_version=str(row.get("pivot_version") or ""),
                    left_first_seen=_parse_graph_time(row.get("left_first_seen")),
                    right_first_seen=_parse_graph_time(row.get("right_first_seen")),
                    pivot_first_seen=_parse_graph_time(row.get("pivot_first_seen")),
                )
            )
        return result


@dataclass
class CandidateValidation:
    accepted_pairs: set[tuple[str, str]] = field(default_factory=set)
    accepted_paths: tuple[GraphPathEvidence, ...] = ()
    redundant_pairs: set[tuple[str, str]] = field(default_factory=set)
    rejected: tuple[tuple[tuple[str, str], str], ...] = ()


def validate_neo4j_paths(
    candidates: CandidateSet,
    observations: Mapping[str, Observation],
    local_pairs: Mapping[tuple[str, str], PairScore],
    *,
    normalizer_version: str,
    allow_cross_cycle: bool,
    max_path_span_seconds: float,
) -> CandidateValidation:
    accepted_pairs: set[tuple[str, str]] = set()
    accepted_paths: list[GraphPathEvidence] = []
    redundant_pairs: set[tuple[str, str]] = set()
    rejected: list[tuple[tuple[str, str], str]] = []

    for paths in candidates.paths.values():
        for evidence in paths:
            pair = evidence.pair
            left = observations.get(evidence.left)
            right = observations.get(evidence.right)
            if left is None or right is None:
                rejected.append((pair, "endpoint_not_in_current_ledger"))
                continue
            if not left.time_quality_ok or not right.time_quality_ok:
                rejected.append((pair, "fallback_endpoint"))
                continue
            if evidence.left_version != normalizer_version or evidence.right_version != normalizer_version:
                rejected.append((pair, "endpoint_version_mismatch"))
                continue
            if evidence.left_relation == evidence.right_relation and evidence.left_entity == evidence.right_entity:
                rejected.append((pair, "indistinct_path"))
                continue

            local_pair = local_pairs.get(pair)
            if local_pair is None or local_pair.l1 < 2:
                rejected.append((pair, "local_l1_below_two"))
                continue
            if local_pair.veto:
                rejected.append((pair, f"local_veto:{local_pair.veto}"))
                continue

            pivot_is_current = evidence.pivot in observations
            if not pivot_is_current and not allow_cross_cycle:
                rejected.append((pair, "cross_cycle_disabled"))
                continue
            if pivot_is_current:
                if local_pair.l3 > 0:
                    redundant_pairs.add(pair)
                    rejected.append((pair, "local_l3_redundant"))
                else:
                    rejected.append((pair, "no_cross_cycle_pivot"))
                continue
            if evidence.pivot_version != normalizer_version:
                rejected.append((pair, "pivot_version_mismatch"))
                continue

            path_times = (
                evidence.left_first_seen,
                evidence.right_first_seen,
                evidence.pivot_first_seen,
            )
            if any(value is None for value in path_times):
                rejected.append((pair, "path_timing_missing"))
                continue
            if (max(path_times) - min(path_times)).total_seconds() > max_path_span_seconds:
                rejected.append((pair, "path_span_exceeded"))
                continue

            accepted_pairs.add(pair)
            accepted_paths.append(evidence)

    return CandidateValidation(
        accepted_pairs=accepted_pairs,
        accepted_paths=tuple(accepted_paths),
        redundant_pairs=redundant_pairs,
        rejected=tuple(rejected),
    )


__all__ = [
    "CandidateSet",
    "CandidateValidation",
    "GraphPathEvidence",
    "validate_neo4j_paths",
]
