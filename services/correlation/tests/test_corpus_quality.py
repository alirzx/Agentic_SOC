from __future__ import annotations

import json
from pathlib import Path

from app._vendor.correlation_core import EvidenceFamily, classify_evidence_families


FIXTURE = Path(__file__).resolve().parent / "fixtures" / "correlation_quality_live_pairs.json"


def test_synthetic_quality_replay_does_not_promote_weak_pairs() -> None:
    pairs = json.loads(FIXTURE.read_text(encoding="utf-8"))

    for pair in pairs:
        result = classify_evidence_families(
            tuple(pair["shared"]),
            token_weights=pair["weights"],
        )

        if pair["kind"] == "ambient_admin":
            assert EvidenceFamily.ASSET in result.positive_families
            assert result.ambient_tokens
        elif pair["kind"] == "private_ip":
            assert EvidenceFamily.NETWORK not in result.positive_families
            assert result.unresolved_tokens
        elif pair["kind"] == "host_process":
            assert EvidenceFamily.ASSET in result.positive_families
            assert EvidenceFamily.PROCESS in result.positive_families
