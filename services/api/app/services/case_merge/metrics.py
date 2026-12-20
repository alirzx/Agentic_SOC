"""Projected merge/split metrics used only in the case-action UI."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from itertools import combinations
from typing import Any

MAX_COHESION_ALERTS = 200


def _sample(rows: list[Mapping[str, Any]], cap: int = MAX_COHESION_ALERTS) -> list[Mapping[str, Any]]:
    if len(rows) <= cap:
        return rows
    stride = max(1, len(rows) // cap)
    return rows[::stride][:cap]


def _time(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
        except ValueError:
            pass
    return datetime.min.replace(tzinfo=UTC)


def purity(rows: Sequence[Mapping[str, Any]]) -> float:
    if not rows:
        return 1.0
    clusters = Counter(
        (str(row.get("rule_name") or "(none)"), str(row.get("host") or "(nohost)"))
        for row in rows
    )
    return round(max(clusters.values()) / len(rows), 4)


def affinity(left: Mapping[str, Any], right: Mapping[str, Any]) -> float:
    same_host = str(left.get("host") or "") == str(right.get("host") or "")
    same_rule = str(left.get("rule_name") or "") == str(right.get("rule_name") or "")
    delta = abs((_time(left.get("time")) - _time(right.get("time"))).total_seconds())
    if same_host and delta <= 1800:
        return 1.0
    if same_host and same_rule:
        return 0.75
    if same_host:
        return 0.5
    if same_rule:
        return 0.25
    return 0.0


def cohesion(rows: Sequence[Mapping[str, Any]]) -> float:
    sample = _sample(list(rows))
    if len(sample) < 2:
        return 1.0
    pairs = list(combinations(sample, 2))
    return round(sum(affinity(left, right) for left, right in pairs) / len(pairs), 4)


def separation(groups: Sequence[Sequence[Mapping[str, Any]]]) -> float:
    if len(groups) < 2:
        return 0.0
    worst = 0.0
    for left_group, right_group in combinations(groups, 2):
        for left in _sample(list(left_group)):
            for right in _sample(list(right_group)):
                worst = max(worst, affinity(left, right))
    return round(worst, 4)


def case_metrics(rows: Sequence[Mapping[str, Any]]) -> dict[str, int | float]:
    return {
        "distinct_alerts": len(rows),
        "occurrences": sum(max(1, int(row.get("occurrence_count") or 1)) for row in rows),
        "distinct_rules": len({str(row.get("rule_name") or "(none)") for row in rows}),
        "purity": purity(rows),
        "cohesion": cohesion(rows),
    }


def merge_projection(
    left_rows: Sequence[Mapping[str, Any]],
    right_rows: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    all_rows = [*left_rows, *right_rows]
    left_metrics = case_metrics(left_rows)
    right_metrics = case_metrics(right_rows)
    before = {
        "case_count": 2,
        "distinct_alerts": len(all_rows),
        "occurrences": int(left_metrics["occurrences"]) + int(right_metrics["occurrences"]),
        "distinct_rules": len({str(row.get("rule_name") or "(none)") for row in all_rows}),
        "purity": round((float(left_metrics["purity"]) + float(right_metrics["purity"])) / 2, 4),
        "cohesion": round((float(left_metrics["cohesion"]) + float(right_metrics["cohesion"])) / 2, 4),
        "separation": separation([list(left_rows), list(right_rows)]),
    }
    after = {"case_count": 1, **case_metrics(all_rows)}
    return {
        "projected": True,
        "before": before,
        "after": after,
        "delta": {
            "case_count": -1,
            "purity": round(float(after["purity"]) - float(before["purity"]), 4),
            "cohesion": round(float(after["cohesion"]) - float(before["cohesion"]), 4),
            "separation": 0.0,
        },
    }


def split_projection(
    parent_rows: Sequence[Mapping[str, Any]],
    groups: Sequence[Sequence[Mapping[str, Any]]],
) -> dict[str, Any]:
    moved_ids = {str(row.get("id")) for group in groups for row in group}
    remaining = [row for row in parent_rows if str(row.get("id")) not in moved_ids]
    members = [list(group) for group in groups]
    if remaining:
        members.append(remaining)
    before = {"case_count": 1, **case_metrics(parent_rows)}
    after = {
        "case_count": len(members),
        "distinct_alerts": len(parent_rows),
        "occurrences": int(before["occurrences"]),
        "distinct_rules": int(before["distinct_rules"]),
        "purity": round(
            sum(purity(group) * len(group) for group in members) / max(1, len(parent_rows)),
            4,
        ),
        "cohesion": round(
            sum(cohesion(group) * len(group) for group in members) / max(1, len(parent_rows)),
            4,
        ),
        "separation": separation(members),
    }
    return {
        "projected": True,
        "before": before,
        "after": after,
        "delta": {
            "case_count": len(members) - 1,
            "purity": round(float(after["purity"]) - float(before["purity"]), 4),
            "cohesion": round(float(after["cohesion"]) - float(before["cohesion"]), 4),
            "separation": float(after["separation"]) - float(before.get("separation", 0.0)),
        },
    }
