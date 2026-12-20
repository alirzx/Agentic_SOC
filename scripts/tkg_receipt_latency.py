"""Aggregate scoped synthetic receipt traces without exposing payloads or IDs.

Input is a JSON array with one row per expected alert. Times are Unix seconds
from synchronized clocks. Use the durable SOC capture, never source event time.
"""
import argparse
import json
import math
import statistics
from pathlib import Path
from uuid import UUID


STAGES = {
    "admission": ("submitted_at", "admitted_at"),
    "graph": ("admitted_at", "graph_ready_at"),
    "semantic": ("admitted_at", "semantic_ready_at"),
    "receiver_binding": ("admitted_at", "receipt_bound_at"),
    "binding": ("captured_at", "receipt_bound_at"),
    "reconciliation_lag": ("receipt_bound_at", "soc_reconciled_at"),
    "triage": ("captured_at", "verdict_at"),
    "readiness": ("evaluated_at", "ready_at"),
    "knowledge_to_ready": ("requested_at", "ready_at"),
    "executor_wait": ("ready_at", "picked_at"),
    "revalidation": ("picked_at", "observed_at"),
    "reassessment": ("child_dispatched_at", "child_finished_at"),
    "knowledge_wait": ("requested_at", "observed_at"),
    "queue": ("requested_at", "dispatched_at"),
    "execution": ("dispatched_at", "finished_at"),
    "end_to_end": ("captured_at", "finished_at"),
    "convergence": ("captured_at", "soc_reconciled_at"),
}


def summarize(rows, expected):
    if not isinstance(rows, list) or len(rows) != expected or expected < 1:
        raise ValueError("incomplete wave")
    seen = set()
    for row in rows:
        identity = tuple(UUID(row[key]) for key in ("kb_id", "source_id", "receipt_id"))
        if identity in seen or row.get("state") != "bound":
            raise ValueError("duplicate or unbound receipt")
        seen.add(identity)
        for key in {key for pair in STAGES.values() for key in pair}:
            value = row.get(key)
            if value is not None and (type(value) not in (int, float) or not math.isfinite(value)):
                raise ValueError("invalid timestamp")
        ordered = [row[key] for key in ("captured_at", "submitted_at", "admitted_at",
                                        "receipt_bound_at", "soc_reconciled_at") if row.get(key) is not None]
        if ordered != sorted(ordered):
            raise ValueError("inconsistent clock order")

    report = {"bound": expected, "unit": "seconds"}
    for stage, (start, end) in STAGES.items():
        durations = sorted(row[end] - row[start] for row in rows
                           if row.get(start) is not None and row.get(end) is not None)
        if durations and durations[0] < 0:
            raise ValueError("negative latency")
        if len(durations) != expected:
            report[stage] = {"measured": len(durations), "status": "UNKNOWN"}
            continue
        span = max(row[end] for row in rows) - min(row[start] for row in rows)
        report[stage] = {
            "mean": statistics.fmean(durations), "max": durations[-1],
            **{f"p{p}": durations[math.ceil(expected * p / 100) - 1] for p in (50, 90, 95, 99)},
            "batch_span": span, "per_second": expected / span if span else None,
        }
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", type=Path)
    parser.add_argument("--expected", type=int, required=True)
    args = parser.parse_args()
    print(json.dumps(summarize(json.loads(args.trace.read_text()), args.expected), allow_nan=False))
