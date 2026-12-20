"""Resolve a rule's output schema: catalog first, then learn it from the alert.

The shipped catalog (``correlation_rule_catalog``, seeded from
``security_content``) answers the question for the rules it knows. A tenant also
runs searches that are not in it — a Splunk ES risk rule, a rule added after the
catalog was generated, somebody's own detection — and the engine must not fall
back to guessing entity names for those.

Resolution order, cheapest first:

1. **LRU + TTL cache** (default 100 rules, 10 minutes). A cycle extracts the same
   handful of rules for every alert, and three passes per cycle re-extract the
   same rows, so without this the same rule would cost a query each time.
2. **`correlation_rule_catalog`** — the authoritative store. A row here is either
   the generated seed, a previously learned schema, or an operator's row.
3. **The shipped JSON artifact** (``app/data/splunk_rule_catalog.json``) — the
   same seed data bundled with the service, used when the database is
   unreachable or the migration has not been applied yet.
4. **Derive from the alert itself** — ``llm_payload.rule.spl`` states exactly
   which columns the search returns. When that cannot be analysed (a raw-event
   macro, ``stats values(*) as *``), the payload's own ``alert_fields`` are the
   best available answer — but a bare field list says nothing about *identity*.
   So before accepting it, the resolver asks the catalog the question it can
   answer: ``rules_emitting(field)`` for every column the alert carries, and
   borrows the ``observation_shape`` + ``observation_key_columns`` of the rule
   those columns most resemble (``derived_from='catalog_neighbors'``). The
   result is written back to the catalog (``source='runtime'``) so it is
   resolved once per rule, not once per alert.

The write is ``ON CONFLICT DO NOTHING`` on purpose: a generated row must never be
overwritten by a runtime guess. If the seed arrives later, it wins by existing.

Both fallbacks are fail-soft. A missing table, a dead database or an unparsable
payload degrades to the next layer; extraction must never block on schema
resolution.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import replace
from typing import Any

import asyncpg

from app.core.config import settings
from app.normalizer.spl_schema import (
    SCHEMA_VERSION,
    RuleSchema,
    derive_schema,
)
from app.services.rule_catalog import RuleCatalog, get_catalog, normalise_rule_name

logger = logging.getLogger(__name__)

#: Sentinel stored in the cache for "resolved, and the answer is nothing".
_NOTHING = object()

#: A neighbouring rule has to share at least this many of the alert's columns.
#: One shared column is a coincidence — ``dest`` alone appears on hundreds of
#: unrelated rules and would make every unknown rule an endpoint rule.
MIN_SHARED_COLUMNS = 2

#: …and those shared columns must cover this much of the alert's column set, or
#: the alert carries too many fields no catalogued rule declares to trust the
#: resemblance at all.
MIN_COLUMN_COVERAGE = 0.5

def _canonical_catalog_rule_name(rule_name: str) -> str:
    text = " ".join(str(rule_name or "").strip().strip("\"'`").split())
    if text.lower().startswith("escu - "):
        text = text[len("escu - ") :]
    if text.lower().endswith(" - rule"):
        text = text[: -len(" - rule")]
    core = text.strip()
    return f"ESCU - {core} - Rule" if core else ""


_SELECT = """
SELECT rule_name, output_fields, output_fields_known, field_kinds,
       observation_shape, observation_key_columns, key_columns_by_kind,
       threat_object_types, data_models, source, derived_from, tenant_id, scope, role_family,
       role_detail, c2_family, schema_hash, source_version, catalog_version,
       search_hash, donor_rule_ids
  FROM correlation_rule_catalog
 WHERE (tenant_id IS NULL OR tenant_id = $2)
   AND rule_name IN ($1, $3)
 ORDER BY
       CASE WHEN tenant_id = $2 AND scope = 'operator' THEN 0
            WHEN tenant_id = $2 AND scope = 'tenant' THEN 1
            WHEN tenant_id IS NULL AND scope = 'operator' THEN 2
            WHEN tenant_id IS NULL AND scope = 'global' THEN 3
            ELSE 4 END,
       (rule_name = $1) DESC,
       rule_name
"""

#: Write one learned row back. Only the provenance the payload actually states is
#: filled in: `category`, `asset_type`, `rule_type` and `status` are
#: ``security_content`` YAML fields, and an alert carries no equivalent — copying
#: `security_domain` into `category`, or `detection_type` into `rule_type`, would
#: put a value of one vocabulary into a column that means another.
_INSERT = """
INSERT INTO correlation_rule_catalog (
    id, rule_name, content_name, rule_id, category, asset_type, security_domain,
    rule_type, status, data_models, output_fields, output_fields_known,
    field_kinds, observation_shape, observation_key_columns, key_columns_by_kind,
    entity_field, entity_type, threat_object_fields, threat_object_types,
    detection_file, search_hash, catalog_version, tenant_id, scope,
    role_family, role_detail, c2_family, schema_hash, source_version,
    replacement_allowed, donor_rule_ids, source, derived_from, sample_alert_id,
    learned_at, created_at, updated_at
) VALUES (
    $1, $2, NULL, NULL, NULL, NULL, $3,
    NULL, NULL, $4::jsonb, $5::jsonb, $6,
    $7::jsonb, $8, $9::jsonb, $10::jsonb,
    NULL, NULL, '[]'::jsonb, '{}'::jsonb, NULL, NULL,
    $11, $14, 'tenant', NULL, NULL, NULL, $15, $16,
    FALSE, $17::jsonb, 'runtime', $12, $13,
    now(), now(), now()
)
ON CONFLICT (tenant_id, rule_name) WHERE tenant_id IS NOT NULL DO NOTHING
"""


def _json(value: Any) -> Any:
    """Decode a ``jsonb`` column (asyncpg returns the raw text)."""
    if value is None:
        return None
    if isinstance(value, (str, bytes, bytearray)):
        try:
            return json.loads(value)
        except (TypeError, ValueError):
            return None
    return value


class TtlLruCache:
    """Small LRU cache whose entries also expire after ``ttl_seconds``.

    Deliberately not ``functools.lru_cache``: that caches process-wide forever
    and cannot hold a "no schema" answer. Entries are bounded both by count
    (evict least-recently-used) and by age, so an operator's change to the
    catalog table becomes visible within one TTL without a restart.

    All operations are synchronous and hold no ``await``, so on a single event
    loop no two tasks can interleave inside a mutation.
    """

    def __init__(self, maxsize: int = 100, ttl_seconds: float = 600.0) -> None:
        self.maxsize = max(1, int(maxsize))
        self.ttl_seconds = max(0.0, float(ttl_seconds))
        self._entries: OrderedDict[str, tuple[float, Any]] = OrderedDict()
        self.hits = 0
        self.misses = 0
        self.expired = 0
        self.evictions = 0

    def get(self, key: str) -> tuple[bool, Any]:
        """Return ``(found, value)``; an expired entry counts as a miss."""
        entry = self._entries.get(key)
        if entry is None:
            self.misses += 1
            return False, None
        stored_at, value = entry
        if self.ttl_seconds and (time.monotonic() - stored_at) > self.ttl_seconds:
            del self._entries[key]
            self.expired += 1
            self.misses += 1
            return False, None
        self._entries.move_to_end(key)
        self.hits += 1
        return True, value

    def put(self, key: str, value: Any) -> None:
        self._entries[key] = (time.monotonic(), value)
        self._entries.move_to_end(key)
        while len(self._entries) > self.maxsize:
            self._entries.popitem(last=False)
            self.evictions += 1

    def clear(self) -> None:
        self._entries.clear()

    def __len__(self) -> int:
        return len(self._entries)

    def stats(self) -> dict[str, int]:
        return {
            "size": len(self._entries),
            "maxsize": self.maxsize,
            "ttl_seconds": int(self.ttl_seconds),
            "hits": self.hits,
            "misses": self.misses,
            "expired": self.expired,
            "evictions": self.evictions,
        }


def _payload_spl(payload: Mapping[str, Any]) -> str | None:
    """The rule's search, from wherever the connector put it."""
    rule = payload.get("rule")
    if isinstance(rule, Mapping):
        for key in ("spl", "search"):
            value = rule.get(key)
            if isinstance(value, str) and value.strip():
                return value
    for key in ("spl", "search"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return None


def _payload_alert_fields(payload: Mapping[str, Any]) -> dict[str, Any]:
    fields = payload.get("alert_fields")
    return dict(fields) if isinstance(fields, Mapping) else {}


def infer_schema_from_neighbours(
    rule_name: str,
    alert_fields: Mapping[str, Any],
    catalog: RuleCatalog,
    *,
    sample_alert_id: str | None = None,
) -> RuleSchema | None:
    """Schema for an unknown rule, borrowed from the catalog rules it resembles.

    ``rules_emitting(field)`` answers "who else emits ``TargetProcessGUID``?" for
    every column the alert carries. The catalogued rule sharing the most columns
    (ties broken towards the tighter rule) donates its observation shape and its
    key columns — the part a bare field list cannot provide.

    Only key columns the alert actually carries are adopted: borrowing a column
    the payload does not have would put a constant empty part in every key of
    that rule. When the resemblance is too thin to be evidence, returns ``None``
    and the caller keeps the plain ``alert_fields`` schema.
    """
    columns = [str(name) for name in alert_fields]
    if len(columns) < MIN_SHARED_COLUMNS:
        return None

    # id(entry) as the key: RuleCatalogEntry carries tuples/mappings in its
    # fields, so it is not usable as a dict key — while the same rule is returned
    # by ``rules_emitting`` once per matching column.
    shared: dict[int, tuple[Any, int]] = {}
    for column in columns:
        for entry in catalog.rules_emitting(column):
            identity = id(entry)
            previous = shared.get(identity)
            shared[identity] = (entry, (previous[1] if previous else 0) + 1)
    if not shared:
        return None

    entry, matched = max(
        shared.values(), key=lambda item: (item[1], -len(item[0].output_fields), item[0].rule_name)
    )
    if matched < MIN_SHARED_COLUMNS or matched / len(columns) < MIN_COLUMN_COVERAGE:
        return None

    spelling = {name.lower(): name for name in columns}
    key_columns = [
        spelling[column.lower()]
        for column in entry.observation_key_columns
        if column.lower() in spelling
    ]
    if not key_columns:
        return None

    base = derive_schema(rule_name, alert_fields=alert_fields, sample_alert_id=sample_alert_id)
    if base is None:
        return None
    donor_ids = tuple(
        identity
        for identity in (entry.rule_id, entry.rule_name)
        if identity
    )
    return replace(
        base,
        observation_shape=entry.observation_shape or base.observation_shape,
        observation_key_columns=tuple(key_columns),
        derived_from="catalog_neighbors",
        output_fields_known=False,
        source="runtime",
        donor_rule_ids=donor_ids,
    )


def _row_to_schema(row: Mapping[str, Any]) -> RuleSchema | None:
    output_fields = _json(row["output_fields"]) or []
    if not output_fields:
        return None
    field_kinds = _json(row["field_kinds"]) or {}
    by_kind = _json(row["key_columns_by_kind"]) or {}
    return RuleSchema(
        rule_name=str(row["rule_name"]),
        output_fields=tuple(str(name) for name in output_fields),
        field_kinds={str(k): str(v) for k, v in field_kinds.items()},
        observation_shape=str(row["observation_shape"] or "generic"),
        observation_key_columns=tuple(
            str(name) for name in (_json(row["observation_key_columns"]) or [])
        ),
        key_columns_by_kind={
            str(kind): tuple(str(name) for name in (columns or []))
            for kind, columns in by_kind.items()
        },
        threat_object_types={
            str(field): str(threat_type)
            for field, threat_type in (_json(row.get("threat_object_types")) or {}).items()
        },
        data_models=tuple(str(dm) for dm in (_json(row["data_models"]) or [])),
        output_fields_known=bool(row["output_fields_known"]),
        derived_from=str(row["derived_from"] or "content"),
        source=str(row["source"] or "security_content"),
        tenant_id=str(row["tenant_id"]) if row["tenant_id"] is not None else None,
        scope=str(row["scope"] or "global"),
        role_family=row["role_family"],
        role_detail=row["role_detail"],
        c2_family=row["c2_family"],
        schema_hash=str(row["schema_hash"] or ("0" * 64)),
        source_version=str(row["source_version"] or "legacy"),
        catalog_version=row["catalog_version"],
        search_hash=row["search_hash"],
        donor_rule_ids=tuple(str(item) for item in (_json(row["donor_rule_ids"]) or [])),
    )


def _entry_to_schema(entry: Any) -> RuleSchema | None:
    if entry is None or not entry.output_fields:
        return None
    return RuleSchema(
        rule_name=entry.rule_name,
        output_fields=tuple(entry.output_fields),
        field_kinds=dict(entry.field_kinds),
        observation_shape=entry.observation_shape or "generic",
        observation_key_columns=tuple(entry.observation_key_columns),
        key_columns_by_kind=dict(entry.key_columns_by_kind),
        threat_object_types=dict(entry.threat_object_types),
        data_models=tuple(entry.data_models),
        output_fields_known=bool(entry.output_fields_known),
        derived_from="content" if entry.derived_from == "content" else entry.derived_from,
        source="security_content" if entry.source == "security_content" else entry.source,
        tenant_id=entry.tenant_id,
        scope=entry.scope,
        role_family=entry.role_family,
        role_detail=entry.role_detail,
        c2_family=entry.c2_family,
        schema_hash=entry.schema_hash,
        source_version=entry.source_version,
        catalog_version=entry.catalog_version,
        search_hash=entry.search_hash,
        donor_rule_ids=entry.donor_rule_ids,
    )


def _merge_catalog_rows(rows: list[Mapping[str, Any]]) -> Mapping[str, Any] | None:
    if not rows:
        return None

    merged = dict(rows[0])

    def json_value(row: Mapping[str, Any], column: str) -> Any:
        return _json(row.get(column))

    for fallback in rows[1:]:
        for column in ("output_fields", "data_models", "donor_rule_ids"):
            values = list(json_value(merged, column) or [])
            seen = set(values)
            for value in json_value(fallback, column) or []:
                if value not in seen:
                    values.append(value)
                    seen.add(value)
            merged[column] = values

        for column in ("field_kinds", "key_columns_by_kind", "threat_object_types"):
            combined = dict(json_value(fallback, column) or {})
            combined.update(json_value(merged, column) or {})
            merged[column] = combined

        shape = str(merged.get("observation_shape") or "")
        if shape in {"", "generic"}:
            merged["observation_shape"] = fallback.get("observation_shape") or shape
            merged["schema_hash"] = fallback.get("schema_hash") or merged.get("schema_hash")
        if not json_value(merged, "observation_key_columns"):
            merged["observation_key_columns"] = json_value(
                fallback, "observation_key_columns"
            ) or []

        merged_role_family = merged.get("role_family")
        fallback_role_family = fallback.get("role_family")
        if not merged_role_family:
            for column in ("role_family", "role_detail"):
                if not merged.get(column):
                    merged[column] = fallback.get(column)
        elif merged_role_family == fallback_role_family and not merged.get("role_detail"):
            merged["role_detail"] = fallback.get("role_detail")
        if not merged.get("c2_family"):
            merged["c2_family"] = fallback.get("c2_family")

        for column in ("catalog_version", "search_hash"):
            if not merged.get(column):
                merged[column] = fallback.get(column)

        current_hash = str(merged.get("schema_hash") or "")
        fallback_hash = str(fallback.get("schema_hash") or "")
        if not current_hash or current_hash == ("0" * 64):
            merged["schema_hash"] = fallback_hash

        merged["output_fields_known"] = bool(
            merged.get("output_fields_known") or fallback.get("output_fields_known")
        )

    return merged


class RuleSchemaResolver:
    """Resolve and cache one rule's schema; learn the ones the catalog lacks."""

    def __init__(
        self,
        pool: asyncpg.Pool | None,
        *,
        catalog: RuleCatalog | None = None,
        cache_size: int | None = None,
        ttl_seconds: float | None = None,
        learning_enabled: bool | None = None,
    ) -> None:
        self._pool = pool
        self._catalog = catalog if catalog is not None else get_catalog()
        self._cache = TtlLruCache(
            maxsize=cache_size if cache_size is not None else settings.rule_schema_cache_size,
            ttl_seconds=(
                ttl_seconds if ttl_seconds is not None else settings.rule_schema_cache_ttl_seconds
            ),
        )
        self._learning_enabled = (
            learning_enabled
            if learning_enabled is not None
            else settings.rule_schema_learning_enabled
        )
        self._db_warned = False
        #: Where each resolution came from, for the cycle log and diagnostics.
        self.counters: dict[str, int] = {
            "cache": 0,
            "catalog_table": 0,
            "shipped_catalog": 0,
            "learned": 0,
            "neighbours": 0,
            "unresolved": 0,
            "persisted": 0,
            "persist_failed": 0,
        }

    @property
    def cache(self) -> TtlLruCache:
        return self._cache

    def reset_counters(self) -> None:
        for key in self.counters:
            self.counters[key] = 0

    async def resolve(
        self,
        rule_name: str | None,
        payload: Mapping[str, Any] | None,
        *,
        tenant_id: str | None = None,
    ) -> RuleSchema | None:
        """Schema for one alert's rule, or ``None`` when there is nothing to use."""
        name = str(rule_name or "").strip()
        if not name:
            self.counters["unresolved"] += 1
            return None

        # Cache on the normalised name so two spellings of one rule
        # ("ESCU - X - Rule" and "X") share an entry instead of learning twice.
        tenant_key = str(tenant_id or "global")
        cache_key = f"{tenant_key}|{normalise_rule_name(name) or name}"
        cached, value = self._cache.get(cache_key)
        if cached:
            self.counters["cache"] += 1
            return None if value is _NOTHING else value

        schema = await self._from_database(name, tenant_id)
        if schema is not None:
            self.counters["catalog_table"] += 1
            self._cache.put(cache_key, schema)
            return schema

        schema = _entry_to_schema(self._catalog.get(name))
        if schema is not None:
            self.counters["shipped_catalog"] += 1
            self._cache.put(cache_key, schema)
            return schema

        schema = await self._learn(name, payload or {}, tenant_id=tenant_id)
        if schema is None:
            self.counters["unresolved"] += 1
            # Cache the negative answer too: without it every alert of an empty
            # rule would re-run derivation and re-query the catalog.
            self._cache.put(cache_key, _NOTHING)
            return None

        self.counters["learned"] += 1
        self._cache.put(cache_key, schema)
        return schema

    # ── layers ────────────────────────────────────────────────────────────
    async def _from_database(self, rule_name: str, tenant_id: str | None) -> RuleSchema | None:
        if self._pool is None:
            return None
        try:
            rows = await self._pool.fetch(
                _SELECT,
                rule_name,
                tenant_id,
                _canonical_catalog_rule_name(rule_name),
            )
        except asyncpg.PostgresError as exc:
            # A missing migration or a dead database must not stop extraction;
            # warn once, then stay quiet until the process restarts.
            if not self._db_warned:
                self._db_warned = True
                logger.warning(
                    "rule_schema_catalog_unavailable error_type=%s", type(exc).__name__
                )
            return None
        merged = _merge_catalog_rows(list(rows))
        if merged is None:
            return None
        return _row_to_schema(merged)

    async def _learn(
        self,
        rule_name: str,
        payload: Mapping[str, Any],
        *,
        tenant_id: str | None,
    ) -> RuleSchema | None:
        if not self._learning_enabled:
            return None
        alert_id = str(payload.get("alert_id") or "").strip() or None
        alert_fields = _payload_alert_fields(payload)
        schema = derive_schema(
            rule_name,
            spl=_payload_spl(payload),
            alert_fields=alert_fields,
            sample_alert_id=alert_id,
        )
        if schema is not None and schema.derived_from != "spl":
            # Nothing was analysable in the search, so the schema is only the
            # payload's field list. Ask the catalog who else emits those columns
            # and take the identity from there instead of leaving the rule with
            # a shape no one declared.
            neighbour = infer_schema_from_neighbours(
                rule_name,
                alert_fields,
                self._catalog,
                sample_alert_id=alert_id,
            )
            if neighbour is not None:
                schema = neighbour
                self.counters["neighbours"] += 1
        if schema is None:
            return None
        if await self._persist(schema, payload, tenant_id=tenant_id):
            self.counters["persisted"] += 1
        return schema

    async def _persist(
        self,
        schema: RuleSchema,
        payload: Mapping[str, Any],
        *,
        tenant_id: str | None,
    ) -> bool:
        if self._pool is None or not self._learning_enabled:
            return False

        if tenant_id is None:
            return False

        alert_id: uuid.UUID | None = None
        raw_alert_id = schema.sample_alert_id or str(payload.get("alert_id") or "")
        try:
            alert_id = uuid.UUID(raw_alert_id) if raw_alert_id else None
        except (ValueError, AttributeError):
            alert_id = None

        try:
            await self._pool.execute(
                _INSERT,
                uuid.uuid4(),
                schema.rule_name[:500],
                str(payload.get("security_domain") or "")[:64] or None,
                json.dumps(list(schema.data_models)),
                json.dumps(list(schema.output_fields)),
                bool(schema.output_fields_known),
                json.dumps(dict(schema.field_kinds)),
                schema.observation_shape,
                json.dumps(list(schema.observation_key_columns)),
                json.dumps(
                    {kind: list(cols) for kind, cols in schema.key_columns_by_kind.items()}
                ),
                schema.catalog_version or SCHEMA_VERSION,
                schema.derived_from,
                alert_id,
                tenant_id,
                schema.schema_hash,
                schema.source_version,
                json.dumps(list(schema.donor_rule_ids)),
            )
        except asyncpg.PostgresError as exc:
            self.counters["persist_failed"] += 1
            if not self._db_warned:
                self._db_warned = True
                logger.warning(
                    "rule_schema_persist_failed error_type=%s error=%s",
                    type(exc).__name__,
                    str(exc).replace("\r", "").replace("\n", " ")[:500],
                )
            return False

        logger.info(
            "rule_schema_learned rule=%s shape=%s fields=%d derived_from=%s",
            schema.rule_name[:120].replace("\r", "").replace("\n", " "),
            schema.observation_shape,
            len(schema.output_fields),
            schema.derived_from,
        )
        return True


_RESOLVER: RuleSchemaResolver | None = None
_RESOLVER_POOL: asyncpg.Pool | None = None


def get_rule_schema_resolver(pool: asyncpg.Pool | None = None) -> RuleSchemaResolver:
    """Process-wide resolver, so the LRU/TTL cache survives a cycle boundary."""
    global _RESOLVER, _RESOLVER_POOL
    if _RESOLVER is None or (pool is not None and pool is not _RESOLVER_POOL):
        _RESOLVER = RuleSchemaResolver(pool)
        _RESOLVER_POOL = pool
    return _RESOLVER


def reset_rule_schema_resolver() -> None:
    """Drop the singleton (tests, or after a pool swap)."""
    global _RESOLVER, _RESOLVER_POOL
    _RESOLVER = None
    _RESOLVER_POOL = None


__all__ = [
    "MIN_COLUMN_COVERAGE",
    "MIN_SHARED_COLUMNS",
    "RuleSchemaResolver",
    "TtlLruCache",
    "get_rule_schema_resolver",
    "infer_schema_from_neighbours",
    "normalise_rule_name",
    "reset_rule_schema_resolver",
]
