"""Splunk REST SIEM integration for Agentic SOC (Phase 8.7)."""

from .client import SplunkClient
from .config import SplunkConfig, load_splunk_config
from .models import SplunkSearchInput, SplunkSearchResult
from .tool import run_splunk_search

__all__ = [
    "SplunkClient",
    "SplunkConfig",
    "SplunkSearchInput",
    "SplunkSearchResult",
    "load_splunk_config",
    "run_splunk_search",
]


def __getattr__(name: str):
    # Lazy exports — avoid circular imports with investigator.ledger.
    if name == "load_inventory":
        from .inventory import load_inventory

        return load_inventory
    if name == "refresh_all_enabled":
        from .inventory import refresh_all_enabled

        return refresh_all_enabled
    if name == "summarize_inventory_for_prompt":
        from .inventory import summarize_inventory_for_prompt

        return summarize_inventory_for_prompt
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
