from uuid import uuid4

import pytest

from scripts.tkg_receipt_latency import summarize


def trace():
    return dict(kb_id=str(uuid4()), source_id=str(uuid4()), receipt_id=str(uuid4()),
                state="bound", captured_at=100, admitted_at=101, receipt_bound_at=104,
                soc_reconciled_at=105, event_time=1)


def test_latency_uses_capture_and_never_substitutes_missing_phases():
    result = summarize([trace(), dict(trace(), captured_at=90, graph_ready_at=102)], 2)
    assert result["binding"]["p50"] == 4
    assert result["binding"]["p95"] == 14
    assert result["convergence"]["p99"] == 15
    assert result["receiver_binding"]["mean"] == 3
    assert result["graph"] == {"measured": 1, "status": "UNKNOWN"}
    assert result["semantic"]["status"] == "UNKNOWN"


def test_invalid_or_incomplete_waves_fail_closed():
    row = trace()
    for rows in ([row], [row, row], [row, dict(trace(), state="pending")],
                 [row, dict(trace(), admitted_at=107)], [row, dict(trace(), graph_ready_at=99)],
                 [row, dict(trace(), captured_at=float("nan"))]):
        with pytest.raises(ValueError):
            summarize(rows, 2)


def test_coordinator_stages_overlap_and_missing_measurements():
    row = dict(trace(), requested_at=102, observed_at=106, dispatched_at=107, finished_at=112)
    result = summarize([row], 1)
    assert result["knowledge_wait"]["p99"] == 4
    assert result["queue"]["p99"] == result["execution"]["p99"] == 5
    assert result["end_to_end"]["p99"] == 12
    assert result["reconciliation_lag"]["p99"] == 1
    assert result["triage"]["status"] == "UNKNOWN"


def test_split_queue_and_revalidation_measurements():
    row = dict(trace(), requested_at=102, evaluated_at=105, ready_at=106,
               picked_at=108, observed_at=109, dispatched_at=109, finished_at=112)
    result = summarize([row], 1)
    assert result["knowledge_to_ready"]["p50"] == 4
    assert result["readiness"]["mean"] == result["revalidation"]["mean"] == 1
    assert result["executor_wait"]["p99"] == 2
    assert result["execution"]["mean"] == 3
    assert result["reassessment"]["status"] == "UNKNOWN"
