import uuid
from datetime import UTC, datetime, timedelta

from app.normalizer.extract_keys import Key
from app.services.active_case_candidates import (
    AttachTier,
    CaseCandidate,
    classify_attach,
    evidence_groups,
)


def candidate(
    case_id: uuid.UUID,
    score: int,
    *,
    shared_tokens: tuple[str, ...] = ("host:srv1", "ip:10.0.0.5"),
    age_seconds: int = 60,
) -> CaseCandidate:
    return CaseCandidate(
        case_id=case_id,
        score=score,
        l1=score,
        l2=0,
        l3=0,
        shared_tokens=shared_tokens,
        evidence_groups=evidence_groups(
            shared_tokens,
            resolved_asset_tokens=frozenset({"host:srv1"}),
            token_weights={"host:srv1": 2, "ip:10.0.0.5": 3},
        ),
        anchor_observation_keys=("anchor",),
        age_seconds=age_seconds,
        veto=None,
    )


def test_classify_attach_requires_strong_evidence_and_clear_winner():
    first = candidate(uuid.uuid4(), 6)
    second = candidate(uuid.uuid4(), 3)

    tier, winner = classify_attach(
        [second, first], threshold=4, min_evidence_groups=2, ambiguity_margin=2
    )

    assert tier == AttachTier.STRONG
    assert winner == first


def test_classify_attach_marks_close_cases_ambiguous():
    first = candidate(uuid.uuid4(), 6)
    second = candidate(uuid.uuid4(), 5)

    tier, winner = classify_attach(
        [first, second], threshold=4, min_evidence_groups=2, ambiguity_margin=2
    )

    assert tier == AttachTier.AMBIGUOUS
    assert winner is None


def test_classify_attach_keeps_old_evidence_as_candidate_only():
    old = candidate(uuid.uuid4(), 8, age_seconds=31 * 86400)

    tier, winner = classify_attach(
        [old], threshold=4, min_evidence_groups=2, ambiguity_margin=2
    )

    assert tier == AttachTier.WEAK
    assert winner == old


def test_evidence_groups_collapse_host_aliases():
    groups = evidence_groups(
        ("host:srv1", "domain:srv1.example.com"),
        resolved_asset_tokens=frozenset({"host:srv1", "domain:srv1.example.com"}),
        token_weights={"host:srv1": 2, "domain:srv1.example.com": 1},
    )

    assert groups == ("asset",)


def test_evidence_groups_preserves_low_weight_host_as_ambient():
    groups = evidence_groups(
        ("host:srv1", "process_name:powershell.exe"),
        token_weights={"host:srv1": 1, "process_name:powershell.exe": 1},
    )

    assert groups == ("process",)
