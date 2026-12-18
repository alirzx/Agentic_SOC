"""Deterministic alert anchor and host extraction policy."""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Mapping
from datetime import UTC, date, datetime
from typing import Any

MERGE_ANCHOR_CAP = 12
SPLIT_ANCHOR_CAP = 16
FALLBACK_HOST = "(nohost)"
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_HOST_KEYS = (
    "host",
    "dest",
    "dest_host",
    "hostname",
    "computer",
    "computer_name",
    "src_host",
)


def _decode_json(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return {}


def payload_of(row: Mapping[str, Any]) -> Mapping[str, Any]:
    value = _decode_json(row.get("llm_payload") or {})
    for _ in range(4):
        if not isinstance(value, Mapping):
            return {}
        nested = value.get("llm_payload")
        if isinstance(nested, (str, Mapping)):
            unwrapped = _decode_json(nested)
            if isinstance(unwrapped, Mapping) and unwrapped:
                value = unwrapped
                continue
        break
    return value if isinstance(value, Mapping) else {}


def alert_host(row: Mapping[str, Any]) -> str:
    payload = payload_of(row)
    alert_fields = payload.get("alert_fields")
    containers: list[Mapping[str, Any]] = []
    if isinstance(alert_fields, Mapping):
        containers.append(alert_fields)
    containers.append(payload)
    for container in containers:
        for key in _HOST_KEYS:
            value = container.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip().lower()

    affected_hosts = row.get("affected_hosts")
    if isinstance(affected_hosts, list):
        for value in affected_hosts:
            if isinstance(value, str) and value.strip():
                return value.strip().lower()
    return FALLBACK_HOST


def event_time_of(row: Mapping[str, Any]) -> datetime:
    raw = row.get("event_time") or row.get("first_seen") or row.get("created_at")
    if isinstance(raw, datetime):
        return raw if raw.tzinfo else raw.replace(tzinfo=UTC)
    if isinstance(raw, str):
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
        except ValueError:
            pass
    return datetime.min.replace(tzinfo=UTC)


def cluster_key(row: Mapping[str, Any]) -> tuple[str, str, date]:
    return (
        str(row.get("rule_name") or "(none)"),
        alert_host(row),
        event_time_of(row).date(),
    )


def select_anchors(
    rows: list[Mapping[str, Any]],
    rule_frequency: Mapping[str, int],
    cap: int = MERGE_ANCHOR_CAP,
) -> list[dict[str, Any]]:
    """Select one reproducible representative per rule/host/day cluster."""

    clusters: dict[tuple[str, str, date], list[Mapping[str, Any]]] = defaultdict(list)
    for row in rows:
        clusters[cluster_key(row)].append(row)

    representatives: list[dict[str, Any]] = []
    for key, cluster in clusters.items():
        ordered = sorted(
            cluster,
            key=lambda row: (
                event_time_of(row),
                -_SEVERITY_RANK.get(str(row.get("severity") or ""), 0),
                str(row.get("id") or ""),
            ),
        )
        lead = ordered[0]
        representatives.append(
            {
                "alert_id": str(lead["id"]),
                "rule_name": key[0],
                "host": key[1],
                "day": key[2].isoformat(),
                "severity": lead.get("severity"),
                "event_time": event_time_of(lead).isoformat(),
                "cluster_size": len(cluster),
                "occurrence_count": max(1, int(lead.get("occurrence_count") or 1)),
            }
        )

    representatives.sort(
        key=lambda item: (
            int(rule_frequency.get(str(item["rule_name"]), 0)),
            -_SEVERITY_RANK.get(str(item.get("severity") or ""), 0),
            -int(item["occurrence_count"]),
            item["event_time"],
            item["alert_id"],
        )
    )
    return representatives[: max(0, cap)]
