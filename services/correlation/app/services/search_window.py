"""Observability-only Splunk search-window diagnostics.

SearchWindows describe the Splunk query window that produced an alert. They are
not correlation entities and never add pair, component, or Case evidence.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime


def _parse_utc(value: str | None) -> datetime | None:
    if not value:
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed


@dataclass(frozen=True)
class SearchWindow:
    earliest: str | None = None
    latest: str | None = None
    search_time: str | None = None
    configured_earliest: str | None = None
    configured_latest: str | None = None
    source: str = "unknown"
    rule_id: str | None = None
    rule_name: str | None = None
    normalizer_version: str = ""
    alert_ids: tuple[str, ...] = ()

    @property
    def earliest_dt(self) -> datetime | None:
        return _parse_utc(self.earliest)

    @property
    def latest_dt(self) -> datetime | None:
        return _parse_utc(self.latest)

    @property
    def duration_seconds(self) -> int:
        earliest = self.earliest_dt
        latest = self.latest_dt
        if earliest is None or latest is None:
            return 0
        return max(0, int((latest - earliest).total_seconds()))

    @property
    def quality(self) -> str:
        earliest = self.earliest_dt
        latest = self.latest_dt
        if earliest is None or latest is None:
            return "missing"
        if latest <= earliest:
            return "invalid"
        return "valid"

    @property
    def window_id(self) -> str:
        payload = {
            "earliest": self.earliest,
            "latest": self.latest,
            "search_time": self.search_time,
            "source": self.source,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

    @property
    def score_contribution(self) -> int:
        return 0

    @property
    def specificity(self) -> str:
        duration = self.duration_seconds
        if duration <= 300:
            return "instant"
        if duration <= 3600:
            return "narrow"
        if duration <= 7200:
            return "standard"
        if duration <= 86400:
            return "broad"
        return "excessive"


@dataclass(frozen=True)
class SearchWindowPairDiagnostic:
    overlap_seconds: int
    adjacent: bool
    score_contribution: int = 0

    @property
    def adjacency(self) -> bool:
        return self.adjacent


def search_window_pair_diagnostic(
    left: SearchWindow,
    right: SearchWindow,
    *,
    adjacency_seconds: int = 300,
) -> SearchWindowPairDiagnostic:
    """Return display-only overlap/adjacency; never modify scoring."""
    if left.quality != "valid" or right.quality != "valid":
        return SearchWindowPairDiagnostic(overlap_seconds=0, adjacent=False)

    left_earliest = left.earliest_dt
    left_latest = left.latest_dt
    right_earliest = right.earliest_dt
    right_latest = right.latest_dt
    if left_earliest is None or left_latest is None or right_earliest is None or right_latest is None:
        return SearchWindowPairDiagnostic(overlap_seconds=0, adjacent=False)

    overlap_start = max(left_earliest, right_earliest)
    overlap_end = min(left_latest, right_latest)
    overlap_seconds = max(0, int((overlap_end - overlap_start).total_seconds()))

    if left_latest <= right_earliest:
        gap_seconds = int((right_earliest - left_latest).total_seconds())
    elif right_latest <= left_earliest:
        gap_seconds = int((left_earliest - right_latest).total_seconds())
    else:
        gap_seconds = 0

    adjacent = overlap_seconds == 0 and 0 <= gap_seconds <= max(0, adjacency_seconds)
    return SearchWindowPairDiagnostic(
        overlap_seconds=overlap_seconds,
        adjacent=adjacent,
    )


__all__ = [
    "SearchWindow",
    "SearchWindowPairDiagnostic",
    "search_window_pair_diagnostic",
]
