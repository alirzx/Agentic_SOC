"""Pure validation helpers for case split group membership."""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from app.services.case_merge.errors import CaseOperationError


def validate_split_groups(
    *,
    parent_ids: Iterable[str],
    groups: Sequence[Sequence[str]],
    allow_singleton: bool = False,
    max_groups: int = 5,
) -> list[list[str]]:
    """Validate and normalize split membership without accessing the database."""

    parent = {str(value) for value in parent_ids}
    if not 1 <= len(groups) <= max_groups:
        raise CaseOperationError(
            "invalid_group_count",
            f"between 1 and {max_groups} split groups are allowed",
            status_code=422,
        )

    normalized: list[list[str]] = []
    seen: set[str] = set()
    for index, raw_group in enumerate(groups):
        group = [str(value) for value in raw_group]
        if not group:
            raise CaseOperationError("empty_group", f"group {index + 1} is empty", status_code=422)
        if len(group) == 1 and not allow_singleton:
            raise CaseOperationError(
                "singleton_group",
                f"group {index + 1} contains one alert; enable singleton explicitly",
                status_code=422,
            )
        if len(set(group)) != len(group):
            raise CaseOperationError(
                "duplicate_alert_in_group",
                f"group {index + 1} repeats an alert",
                status_code=422,
            )
        foreign = [value for value in group if value not in parent]
        if foreign:
            raise CaseOperationError(
                "alert_not_in_case",
                f"group {index + 1} contains {len(foreign)} alert(s) not owned by the parent",
                status_code=422,
                context={"alert_ids": foreign[:100]},
            )
        overlap = seen.intersection(group)
        if overlap:
            raise CaseOperationError(
                "overlapping_groups",
                f"group {index + 1} repeats {len(overlap)} alert(s)",
                status_code=422,
                context={"alert_ids": sorted(overlap)[:100]},
            )
        seen.update(group)
        normalized.append(group)

    if len(seen) >= len(parent):
        raise CaseOperationError(
            "parent_would_be_empty",
            "a split must leave at least one canonical alert in the parent case",
            status_code=422,
        )
    return normalized
