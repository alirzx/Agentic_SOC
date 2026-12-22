from pathlib import Path

from app.services.case_merge.evidence import (
    MergeEligibility,
    evaluate_merge_evidence,
)
from app.services.case_merge.candidates import nearest_event_temporal_score
from app.services.tkg_evaluation.bundle import normalize_alert


def test_candidate_discovery_has_no_unbounded_all_pairs_pass() -> None:
    source = (
        Path(__file__).resolve().parents[1]
        / "app/services/case_merge/candidates.py"
    ).read_text(encoding="utf-8")

    assert "combinations(cards.values(), 2)" not in source
    assert "MERGE_CANDIDATE_PAIR_CAP" in source


def test_candidate_discovery_supports_explicit_closed_case_filter() -> None:
    endpoint = (
        Path(__file__).resolve().parents[1]
        / "app/api/v1/endpoints/case_merge.py"
    ).read_text(encoding="utf-8")
    candidates = (
        Path(__file__).resolve().parents[1]
        / "app/services/case_merge/candidates.py"
    ).read_text(encoding="utf-8")

    assert "include_closed: bool = Query(default=False)" in endpoint
    assert "include_closed=include_closed" in endpoint
    assert "include_closed: bool = False" in candidates
    assert "if include_closed:" in candidates


def test_candidate_discovery_does_not_bind_nullable_case_id() -> None:
    source = (
        Path(__file__).resolve().parents[1]
        / "app/services/case_merge/candidates.py"
    ).read_text(encoding="utf-8")

    assert ":case_id IS NULL" not in source
    assert "CAST(:case_id AS UUID)" in source


def test_administrator_pair_is_weak_ambient_identity() -> None:
    result = evaluate_merge_evidence(
        (
            {"kind": "host", "value": "win-dc-974", "alerts_left": 1, "alerts_right": 1},
            {"kind": "user", "value": "administrator", "alerts_left": 1, "alerts_right": 1},
        ),
        techniques=("T1110.003",),
    )

    assert result.eligible is False
    assert result.eligibility == MergeEligibility.WEAK_AMBIENT_IDENTITY


def test_private_ip_pair_is_unresolved() -> None:
    result = evaluate_merge_evidence(
        (
            {"kind": "ip", "value": "192.168.12.46", "alerts_left": 1, "alerts_right": 1},
        ),
    )

    assert result.eligible is False
    assert result.eligibility == MergeEligibility.UNRESOLVED_PRIVATE_IP


def test_process_guid_and_host_are_eligible() -> None:
    result = evaluate_merge_evidence(
        (
            {"kind": "host", "value": "ns1", "alerts_left": 1, "alerts_right": 1},
            {"kind": "process_guid", "value": "ns1|abc", "alerts_left": 1, "alerts_right": 1},
        ),
    )

    assert result.eligible is True
    assert result.eligibility == MergeEligibility.ELIGIBLE


def test_broad_overlapping_case_ranges_do_not_get_full_temporal_score() -> None:
    left_times = ["2026-01-01T00:00:00Z", "2026-12-01T00:00:00Z"]
    right_times = ["2026-05-01T00:00:00Z", "2026-11-30T00:00:00Z"]

    assert nearest_event_temporal_score(left_times, right_times) == 0.0


def test_tkg_bundle_preserves_process_guid() -> None:
    item = normalize_alert(
        {"llm_payload": '{"alert_fields":{"process_guid":"host|abc"}}'}
    )

    assert item["process_guids"] == ["host|abc"]
