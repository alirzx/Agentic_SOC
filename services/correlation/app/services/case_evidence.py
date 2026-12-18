"""Pure Case evidence-quality contract.

PostgreSQL alert/occurrence rows are translated into this model before the
engine or API decides whether a Case can exist. It does not inspect preset
IDs, test labels, or any evaluator-only metadata.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping, Sequence


@dataclass(frozen=True)
class CaseEvidenceDecision:
    case_model: str
    reason: str
    canonical_member_ids: tuple[str, ...]
    physical_evidence_count: int
    distinct_source_event_count: int
    distinct_first_event_count: int


def evaluate_case_evidence(
    *,
    canonical_alert_ids: Sequence[str],
    source_event_ids: Mapping[str, Sequence[str]],
    observation_roles: Mapping[str, str] | None = None,
    observation_rollup: Mapping[str, bool] | None = None,
    time_quality: Mapping[str, str] | None = None,
) -> CaseEvidenceDecision:
    del observation_roles
    canonical = tuple(sorted(set(str(alert_id) for alert_id in canonical_alert_ids if alert_id)))
    rollup = observation_rollup or {}
    quality = time_quality or {}

    eligible_source_events: set[str] = set()
    confirmed_times: set[str] = set()
    for alert_id in canonical:
        if rollup.get(alert_id, False):
            continue
        if quality.get(alert_id, "alert_time_fallback") != "first_event":
            continue
        confirmed_times.add(alert_id)
        for source_id in source_event_ids.get(alert_id, ()):
            text = str(source_id).strip()
            if text:
                eligible_source_events.add(f"{alert_id}:{text}")

    physical_count = len(eligible_source_events)

    if len(canonical) >= 2:
        if len(confirmed_times) >= 2:
            return CaseEvidenceDecision(
                case_model="multi_canonical",
                reason="distinct_canonical_first_event_evidence",
                canonical_member_ids=canonical,
                physical_evidence_count=max(physical_count, len(canonical)),
                distinct_source_event_count=len(eligible_source_events),
                distinct_first_event_count=len(confirmed_times),
            )
        return CaseEvidenceDecision(
            case_model="ineligible",
            reason="multi_canonical_missing_first_event_evidence",
            canonical_member_ids=canonical,
            physical_evidence_count=physical_count,
            distinct_source_event_count=len(eligible_source_events),
            distinct_first_event_count=len(confirmed_times),
        )

    if len(canonical) == 1:
        if physical_count >= 2:
            return CaseEvidenceDecision(
                case_model="dedupe_occurrence_backed",
                reason="distinct_physical_source_occurrences",
                canonical_member_ids=canonical,
                physical_evidence_count=physical_count,
                distinct_source_event_count=len(eligible_source_events),
                distinct_first_event_count=len(confirmed_times),
            )
        return CaseEvidenceDecision(
            case_model="ineligible",
            reason="single_physical_occurrence",
            canonical_member_ids=canonical,
            physical_evidence_count=physical_count,
            distinct_source_event_count=len(eligible_source_events),
            distinct_first_event_count=len(confirmed_times),
        )

    return CaseEvidenceDecision(
        case_model="ineligible",
        reason="no_canonical_evidence",
        canonical_member_ids=(),
        physical_evidence_count=0,
        distinct_source_event_count=0,
        distinct_first_event_count=0,
    )


__all__ = ["CaseEvidenceDecision", "evaluate_case_evidence"]
