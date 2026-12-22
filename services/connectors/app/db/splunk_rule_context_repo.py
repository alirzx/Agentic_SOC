"""Persistent Splunk saved-search context used by Simple-mode payloads."""

from __future__ import annotations

import copy
import json
import logging
import time
import uuid
from collections import OrderedDict
from datetime import datetime
from typing import Any, Callable

from sqlalchemy import text

logger = logging.getLogger(__name__)

RuleContextCacheKey = tuple[str, str, str]


def normalize_rule_key(value: Any) -> str:
    """Canonical lookup key shared by database rows and connector payloads."""
    if value is None:
        return ""
    return str(value).strip().casefold()


class RuleContextTtlLru:
    """Small process-local LRU with a one-hour TTL by default."""

    def __init__(
        self,
        *,
        max_entries: int = 50,
        ttl_seconds: float = 60.0 * 60.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._max_entries = max(1, int(max_entries))
        self._ttl_seconds = max(0.0, float(ttl_seconds))
        self._clock = clock or time.monotonic
        self._entries: OrderedDict[
            RuleContextCacheKey, tuple[float, dict[str, Any]]
        ] = OrderedDict()

    def get(self, key: RuleContextCacheKey) -> dict[str, Any] | None:
        cached = self._entries.get(key)
        if cached is None:
            return None
        stored_at, value = cached
        if self._ttl_seconds and self._clock() - stored_at > self._ttl_seconds:
            self._entries.pop(key, None)
            return None
        self._entries.move_to_end(key)
        return copy.deepcopy(value)

    def put(self, key: RuleContextCacheKey, value: dict[str, Any]) -> None:
        self._entries[key] = (self._clock(), copy.deepcopy(value))
        self._entries.move_to_end(key)
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)

    def clear_connector(self, tenant_id: uuid.UUID, connector_id: uuid.UUID) -> None:
        tenant_key = str(tenant_id)
        connector_key = str(connector_id)
        for key in list(self._entries):
            if key[:2] == (tenant_key, connector_key):
                self._entries.pop(key, None)

    def clear(self) -> None:
        self._entries.clear()

    def __len__(self) -> int:
        return len(self._entries)


_RULE_CONTEXT_CACHE = RuleContextTtlLru()

_SELECT_RULE_CONTEXTS = text(
    """
    SELECT rule_key, rule_name, spl, title_template, description_template,
           description, macro_definitions
      FROM splunk_rule_context
     WHERE tenant_id = :tenant_id
       AND connector_id = :connector_id
       AND rule_key = ANY(CAST(:rule_keys AS text[]))
    """
)

_SELECT_REFRESHED_AT = text(
    """
    SELECT max(refreshed_at) AS refreshed_at, count(*) AS rule_count
      FROM splunk_rule_context
     WHERE tenant_id = :tenant_id
       AND connector_id = :connector_id
    """
)

_UPSERT_RULE_CONTEXT = text(
    """
    INSERT INTO splunk_rule_context (
        tenant_id, connector_id, rule_key, rule_name, spl,
        title_template, description_template, description, is_enabled,
        cron_schedule, dispatch_earliest, dispatch_latest, macro_definitions,
        refreshed_at, updated_at
    ) VALUES (
        :tenant_id, :connector_id, :rule_key, :rule_name, :spl,
        :title_template, :description_template, :description, :is_enabled,
        :cron_schedule, :dispatch_earliest, :dispatch_latest,
        CAST(:macro_definitions AS jsonb), :refreshed_at, :updated_at
    )
    ON CONFLICT (tenant_id, connector_id, rule_key)
    DO UPDATE SET
        rule_name = EXCLUDED.rule_name,
        spl = EXCLUDED.spl,
        title_template = EXCLUDED.title_template,
        description_template = EXCLUDED.description_template,
        description = EXCLUDED.description,
        is_enabled = EXCLUDED.is_enabled,
        cron_schedule = EXCLUDED.cron_schedule,
        dispatch_earliest = EXCLUDED.dispatch_earliest,
        dispatch_latest = EXCLUDED.dispatch_latest,
        macro_definitions = EXCLUDED.macro_definitions,
        refreshed_at = EXCLUDED.refreshed_at,
        updated_at = EXCLUDED.updated_at
    """
)

_DELETE_STALE_RULE_CONTEXTS = text(
    """
    DELETE FROM splunk_rule_context
     WHERE tenant_id = :tenant_id
       AND connector_id = :connector_id
       AND NOT (rule_key = ANY(CAST(:rule_keys AS text[])))
    """
)

_DELETE_ALL_RULE_CONTEXTS = text(
    """
    DELETE FROM splunk_rule_context
     WHERE tenant_id = :tenant_id
       AND connector_id = :connector_id
    """
)


def _decode_json(value: Any, default: Any) -> Any:
    if value is None:
        return copy.deepcopy(default)
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (TypeError, ValueError, json.JSONDecodeError):
            return copy.deepcopy(default)
    return copy.deepcopy(value)


def _row_to_context(row: dict[str, Any]) -> dict[str, Any]:
    macros = _decode_json(row.get("macro_definitions"), [])
    macros = macros if isinstance(macros, list) else []
    return {
        "search_name": row.get("rule_name"),
        "spl": row.get("spl"),
        "title_template": row.get("title_template"),
        "description_template": row.get("description_template"),
        "description": row.get("description"),
        "macros": copy.deepcopy(macros),
        "macro_definitions": copy.deepcopy(macros),
    }


def _entry_to_params(
    *,
    tenant_id: uuid.UUID,
    connector_id: uuid.UUID,
    entry: dict[str, Any],
    refreshed_at: datetime,
) -> dict[str, Any]:
    macros = entry.get("macros")
    if not isinstance(macros, list):
        macros = entry.get("macro_definitions")
    macros = macros if isinstance(macros, list) else []
    return {
        "tenant_id": tenant_id,
        "connector_id": connector_id,
        "rule_key": normalize_rule_key(entry.get("rule_name") or entry.get("search_name")),
        "rule_name": str(entry.get("rule_name") or entry.get("search_name") or "").strip(),
        "spl": entry.get("spl"),
        "title_template": entry.get("title_template"),
        "description_template": entry.get("description_template"),
        "description": entry.get("description"),
        "is_enabled": entry.get("is_enabled") is not False,
        "cron_schedule": entry.get("cron_schedule"),
        "dispatch_earliest": entry.get("earliest"),
        "dispatch_latest": entry.get("latest"),
        "macro_definitions": json.dumps(macros),
        "refreshed_at": refreshed_at,
        "updated_at": refreshed_at,
    }


async def load_rule_contexts(
    connection: Any,
    *,
    tenant_id: uuid.UUID,
    connector_id: uuid.UUID,
    rule_names: list[str],
) -> dict[str, dict[str, Any]]:
    """Load all requested rules with at most one database round-trip."""
    ordered_keys = list(
        dict.fromkeys(
            key
            for key in (normalize_rule_key(name) for name in rule_names)
            if key
        )
    )
    if not ordered_keys:
        return {}

    contexts: dict[str, dict[str, Any]] = {}
    missing: list[str] = []
    for rule_key in ordered_keys:
        cache_key = (str(tenant_id), str(connector_id), rule_key)
        cached = _RULE_CONTEXT_CACHE.get(cache_key)
        if cached is None:
            missing.append(rule_key)
        else:
            contexts[rule_key] = cached

    if not missing:
        return contexts

    try:
        result = await connection.execute(
            _SELECT_RULE_CONTEXTS,
            {
                "tenant_id": tenant_id,
                "connector_id": connector_id,
                "rule_keys": missing,
            },
        )
        rows = result.mappings().all()
    except Exception as exc:  # noqa: BLE001 - payload enrichment is fail-soft
        logger.warning(
            "splunk_rule_context.load_failed error_type=%s",
            type(exc).__name__,
        )
        return contexts

    for raw_row in rows:
        row = dict(raw_row)
        rule_key = normalize_rule_key(row.get("rule_key"))
        if not rule_key:
            continue
        context = _row_to_context(row)
        contexts[rule_key] = context
        _RULE_CONTEXT_CACHE.put(
            (str(tenant_id), str(connector_id), rule_key), context
        )
    return contexts


async def latest_rule_context_refresh(
    connection: Any,
    *,
    tenant_id: uuid.UUID,
    connector_id: uuid.UUID,
) -> tuple[datetime | None, int]:
    """Return catalog freshness and row count for one connector."""
    try:
        result = await connection.execute(
            _SELECT_REFRESHED_AT,
            {
                "tenant_id": tenant_id,
                "connector_id": connector_id,
            },
        )
        rows = result.mappings().all()
    except Exception as exc:  # noqa: BLE001 - missing migration is fail-soft
        logger.warning(
            "splunk_rule_context.freshness_failed error_type=%s",
            type(exc).__name__,
        )
        return None, 0
    if not rows:
        return None, 0
    row = rows[0]
    return row.get("refreshed_at"), int(row.get("rule_count") or 0)


async def replace_rule_context_snapshot(
    connection: Any,
    *,
    tenant_id: uuid.UUID,
    connector_id: uuid.UUID,
    entries: list[dict[str, Any]],
    refreshed_at: datetime,
) -> int:
    """Replace stale rows with one successful live Splunk snapshot."""
    by_key: dict[str, dict[str, Any]] = {}
    for entry in entries:
        rule_key = normalize_rule_key(entry.get("rule_name") or entry.get("search_name"))
        if rule_key:
            by_key[rule_key] = entry

    params = [
        _entry_to_params(
            tenant_id=tenant_id,
            connector_id=connector_id,
            entry=entry,
            refreshed_at=refreshed_at,
        )
        for entry in by_key.values()
    ]
    if params:
        await connection.execute(_UPSERT_RULE_CONTEXT, params)

    if by_key:
        await connection.execute(
            _DELETE_STALE_RULE_CONTEXTS,
            {
                "tenant_id": tenant_id,
                "connector_id": connector_id,
                "rule_keys": list(by_key),
            },
        )
    else:
        await connection.execute(
            _DELETE_ALL_RULE_CONTEXTS,
            {
                "tenant_id": tenant_id,
                "connector_id": connector_id,
            },
        )

    _RULE_CONTEXT_CACHE.clear_connector(tenant_id, connector_id)
    return len(by_key)


def clear_rule_context_cache(
    *,
    tenant_id: uuid.UUID | None = None,
    connector_id: uuid.UUID | None = None,
) -> None:
    if tenant_id is None or connector_id is None:
        _RULE_CONTEXT_CACHE.clear()
        return
    _RULE_CONTEXT_CACHE.clear_connector(tenant_id, connector_id)


__all__ = [
    "RuleContextTtlLru",
    "clear_rule_context_cache",
    "latest_rule_context_refresh",
    "load_rule_contexts",
    "normalize_rule_key",
    "replace_rule_context_snapshot",
]
