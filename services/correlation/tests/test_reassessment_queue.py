import uuid

from app.services.reassessment_queue import (
    priority_for_alert,
    reassessment_trigger_fingerprint,
)


def test_reassessment_trigger_fingerprint_changes_with_evidence():
    tenant = uuid.uuid4()
    first = reassessment_trigger_fingerprint(
        tenant,
        "observation-a",
        ("host:srv1", "ip:10.0.0.5"),
        "2.5.0",
        "2026-12-12",
    )
    second = reassessment_trigger_fingerprint(
        tenant,
        "observation-b",
        ("host:srv1", "ip:10.0.0.5"),
        "2.5.0",
        "2026-12-12",
    )

    assert len(first) == 64
    assert first != second


def test_reassessment_priority_prefers_true_positive_and_severity():
    critical = priority_for_alert("critical", "true_positive")
    high_review = priority_for_alert("high", "needs_review")
    medium_tp = priority_for_alert("medium", "true_positive")

    assert critical > medium_tp > high_review
