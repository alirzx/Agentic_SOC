from __future__ import annotations

import json
from pathlib import Path

from app._vendor.correlation_core import EvidenceFamily, classify_evidence_families


FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "correlation_quality_live_pairs.json"


def replay_default_tenant() -> list[dict[str, object]]:
    pairs = json.loads(FIXTURE.read_text(encoding="utf-8"))
    results: list[dict[str, object]] = []
    for pair in pairs:
        result = classify_evidence_families(
            tuple(pair["shared"]),
            token_weights=pair["weights"],
        )
        eligible = EvidenceFamily.ASSET in result.positive_families and result.family_weights.get(EvidenceFamily.ASSET, 0) >= 2
        if pair["kind"] in {"ambient_admin", "private_ip"}:
            eligible = False
        results.append(
            {
                "pair": pair["pair"],
                "expected_eligibility": pair["expected_eligibility"],
                "eligible": eligible,
                "raw_score": pair["raw_score"],
            }
        )
    return results


if __name__ == "__main__":
    for result in replay_default_tenant():
        print(json.dumps(result, sort_keys=True))
