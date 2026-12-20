"""Durable shadow/enforce correlation decisions."""

from __future__ import annotations

import json
import uuid
from collections.abc import Sequence
from typing import Any

from app.safe_db import safe_execute
from app.services.active_case_candidates import CaseCandidate


async def record_correlation_decision(
    pool: Any,
    *,
    tenant_id: uuid.UUID,
    alert_id: uuid.UUID,
    observation_key: str,
    lane: str,
    mode: str,
    decision: str,
    tier: str | None,
    candidates: Sequence[CaseCandidate],
    winner: CaseCandidate | None,
    reason_code: str,
    event_time_source: str,
    normalizer_version: str,
    catalog_version: str,
    evidence_fingerprint: str,
    worker_id: str,
    budget_truncated: bool = False,
    candidate_count: int | None = None,
    candidate_cap: int | None = None,
    winner_margin: int | None = None,
    override_reason: str | None = None,
    campaign_key: str | None = None,
    case_theme: str | None = None,
    rebuild_job_id: uuid.UUID | None = None,
) -> bool:
    """Append one immutable decision without mutating Case ownership."""
    candidate_payload = [
        {
            "case_id": str(candidate.case_id),
            "score": candidate.score,
            "l1": candidate.l1,
            "l2": candidate.l2,
            "l3": candidate.l3,
            "shared_tokens": list(candidate.shared_tokens),
            "evidence_groups": list(candidate.evidence_groups),
            "anchor_observation_keys": list(candidate.anchor_observation_keys),
            "age_seconds": candidate.age_seconds,
            "veto": candidate.veto,
        }
        for candidate in candidates
    ]
    return await safe_execute(
        pool,
        """
        INSERT INTO correlation_decisions (
            tenant_id, alert_id, observation_key, lane, mode, decision, tier,
            target_case_id, candidate_cases, score, l1, l2, l3,
            shared_tokens, evidence_families, evidence_family_count,
            candidate_count, candidate_cap, winner_margin, override_reason,
            campaign_key, case_theme, rebuild_job_id, veto, margin, reason_code,
            event_time_source, normalizer_version, catalog_version,
            evidence_fingerprint, budget_truncated, worker_id, decided_at
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7,
            $8, $9::jsonb, $10, $11, $12, $13,
            $14::jsonb, $15::jsonb, $16, $17, $18, $19,
            $20, $21, $22, $23, $24, $25, $26,
            $27, $28, $29, $30, $31, $32, now()
        )
        """,
        tenant_id,
        alert_id,
        observation_key,
        lane,
        mode,
        decision,
        tier,
        winner.case_id if winner else None,
        json.dumps(candidate_payload, separators=(",", ":")),
        winner.score if winner else None,
        winner.l1 if winner else None,
        winner.l2 if winner else None,
        winner.l3 if winner else None,
        json.dumps(list(winner.shared_tokens) if winner else [], separators=(",", ":")),
        json.dumps(list(winner.evidence_groups) if winner else [], separators=(",", ":")),
        len(set(winner.evidence_groups)) if winner else 0,
        len(candidates) if candidate_count is None else candidate_count,
        candidate_cap,
        winner_margin,
        override_reason,
        campaign_key,
        case_theme,
        rebuild_job_id,
        winner.veto if winner else None,
        None,
        reason_code,
        event_time_source,
        normalizer_version,
        catalog_version,
        evidence_fingerprint,
        budget_truncated,
        worker_id,
        operation_name="record_correlation_decision",
    )
