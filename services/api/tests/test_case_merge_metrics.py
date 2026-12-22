from __future__ import annotations

from datetime import UTC, datetime

from app.services.case_merge.metrics import merge_projection, split_projection
from app.services.case_merge.rationale import merge_rationale, split_rationale


def _row(alert_id: str, minute: int, *, occurrence_count: int = 1, host: str = "dc1") -> dict:
    return {
        "id": alert_id,
        "rule_name": "WMI",
        "host": host,
        "time": datetime(2026, 12, 5, 10, minute, tzinfo=UTC),
        "occurrence_count": occurrence_count,
    }


def test_merged_case_status_prefers_more_active_status() -> None:
    from app.services.case_merge.merge import merged_case_status

    assert merged_case_status("closed", "open") == "new"
    assert merged_case_status("closed", "investigating") == "investigating"
    assert merged_case_status("resolved", "investigating") == "investigating"
    assert merged_case_status("pending", "in_progress") == "investigating"
    assert merged_case_status("closed", "closed") == "closed"


def test_merge_projection_counts_winners_and_occurrences_separately():
    changes = merge_projection([_row("a", 0, occurrence_count=3)], [_row("b", 10, occurrence_count=2)])
    assert changes["after"]["distinct_alerts"] == 2
    assert changes["after"]["occurrences"] == 5
    assert changes["delta"]["case_count"] == -1


def test_split_projection_preserves_total_membership():
    parent = [_row("a", 0), _row("b", 1), _row("c", 20, host="dc2")]
    changes = split_projection(parent, [[parent[2]]])
    assert changes["before"]["distinct_alerts"] == 3
    assert changes["after"]["distinct_alerts"] == 3
    assert changes["after"]["case_count"] == 2


def test_rationale_is_bounded_two_paragraphs_and_has_no_ground_truth_leak():
    changes = merge_projection([_row("a", 0)], [_row("b", 10)])
    rationale = merge_rationale(
        left={"label": "CASE-A", "alerts": 1},
        right={"label": "CASE-B", "alerts": 1},
        shared_entities=[{"kind": "host", "value": "dc1"}],
        graph_links=[{"hops": 2}],
        conflicts=[],
        score_changes=changes,
        evidence_mode="anchors",
    )
    assert len(rationale) <= 1200
    assert rationale.count("\n\n") == 1
    for banned in ("preset", "ground truth", "expected case", "macro", "f1"):
        assert banned not in rationale.lower()


def test_split_rationale_labels_scores_as_projected():
    parent = [_row("a", 0), _row("b", 1), _row("c", 20, host="dc2")]
    changes = split_projection(parent, [[parent[2]]])
    rationale = split_rationale(
        group_labels=["WMI @ dc2"],
        score_changes=changes,
        separation_score=0.25,
        evidence_mode="local",
    )
    assert "Projected purity" in rationale
    assert rationale.count("\n\n") == 1
