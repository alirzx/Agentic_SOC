"""Allow-list policy for weekly SIEM inventory discovery SPLs.

Investigation-time ``spl_policy.validate_spl_query`` continues to reject
``inputlookup`` / ``rest`` / write commands. Inventory jobs use this module
instead so asset lookups and datamodel REST probes can run on a schedule.
"""

from __future__ import annotations

import re

from .errors import SplunkQueryValidationError

# Exact discovery templates (whitespace-normalised match after lowercasing).
_ALLOWED_TEMPLATES: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\|\s*inputlookup\s+sai_asset_lookup(?:\s*\|\s*head\s+\d+)?\s*$", re.I),
    re.compile(
        r"^\|\s*tstats\s+count\s+where\s+index=\*\s+by\s+index(?:,\s*source)?,\s*sourcetype\s*$",
        re.I,
    ),
    re.compile(r"^search\s+index=[a-z0-9_\-*]+\s*\|\s*fieldsummary(?:\s+maxvals=\d+)?\s*$", re.I),
    re.compile(r"^index=[a-z0-9_\-*]+\s*\|\s*fieldsummary(?:\s+maxvals=\d+)?\s*$", re.I),
    re.compile(r"^\|\s*rest\s+/services(?:NS/[^/\s]+/[^/\s]+)?/datamodel(?:/[^/\s]+)?(?:\s*\|\s*.+)?\s*$", re.I),
    re.compile(r"^\|\s*from\s+datamodel:?[A-Za-z0-9_.]+\s*\|\s*head\s+0\s*$", re.I),
)

_BLOCKED_FRAGMENTS = (
    "| delete",
    "| collect",
    "| outputlookup",
    "| outputcsv",
    "| sendemail",
    "| map",
    "| run",
    "| script",
)


def is_inventory_spl_allowed(query: str) -> bool:
    stripped = (query or "").strip()
    if not stripped:
        return False
    lowered = stripped.lower()
    for token in _BLOCKED_FRAGMENTS:
        if token in lowered:
            return False
    return any(pat.match(stripped) for pat in _ALLOWED_TEMPLATES)


def validate_inventory_spl(query: str, *, max_length: int = 2000) -> str:
    """Validate and return the trimmed inventory SPL. Raises on rejection."""
    stripped = (query or "").strip()
    if not stripped:
        raise SplunkQueryValidationError("inventory query must not be empty")
    if len(stripped) > max_length:
        raise SplunkQueryValidationError(f"inventory query exceeds max length ({max_length})")
    if not is_inventory_spl_allowed(stripped):
        raise SplunkQueryValidationError("SPL is not an allow-listed inventory discovery query")
    return stripped


def discovery_queries(*, top_indexes: list[str] | None = None, max_fieldsummary: int = 3) -> list[tuple[str, str]]:
    """Return (purpose, spl) pairs for one inventory cycle."""
    queries: list[tuple[str, str]] = [
        ("asset_lookup", "| inputlookup sai_asset_lookup | head 500"),
        ("log_surface", "| tstats count where index=* by index, source, sourcetype"),
        ("datamodel_rest", "| rest /services/datamodel | fields title, eai:acl.app | head 200"),
    ]
    for name in (top_indexes or [])[:max_fieldsummary]:
        safe = "".join(ch for ch in name if ch.isalnum() or ch in "_-*")
        if not safe:
            continue
        queries.append(("fieldsummary", f"index={safe} | fieldsummary maxvals=20"))
    return queries
