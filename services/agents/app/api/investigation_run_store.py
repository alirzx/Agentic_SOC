"""Durable investigation run poll-store (Redis + in-process fallback).

Alert Detail and Case Workspace poll investigation status by ``run_id``.
Those runs used to live only in a process-local dict, so any agents
restart (or a future multi-worker deploy) made ``GET …/investigations/{id}``
return 404 while the background task was still valid in the ledger.

This module mirrors every write to Redis when ``REDIS_URL`` is reachable,
and hydrates the in-process cache on miss so pollers survive restarts.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import time
from collections import OrderedDict
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import structlog

from app.core.investigation_activity import InvestigationActivity
from app.core.investigation_settings import investigation_settings

logger = structlog.get_logger()

# Per-attempt progress cannot shadow a durable result or a later lease.
durable_attempt = ContextVar("durable_attempt", default=None)
presentation_attempt = ContextVar("presentation_attempt", default=None)


def progress_key(run_id, generation=None):
    attempt = presentation_attempt.get()
    if generation is None and attempt and str(run_id) == attempt[0]:
        generation = attempt[1]
    return f"attempt:{run_id}:{generation}" if generation is not None else str(run_id)


TERMINAL_STATES = frozenset({"completed", "failed", "cancelled", "closed"})
_KEY_PREFIX = "aisoc:agents:inv_run:"
_MEMORY: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()

try:
    import redis.asyncio as aioredis  # type: ignore[import]

    _redis: aioredis.Redis | None = None

    async def _get_redis() -> aioredis.Redis | None:
        global _redis
        if _redis is not None:
            return _redis
        url = os.environ.get("REDIS_URL", "").strip()
        if not url:
            return None
        try:
            timeout = investigation_settings().redis_timeout_seconds
            _redis = aioredis.from_url(url, decode_responses=True, socket_connect_timeout=timeout, socket_timeout=timeout)
            return _redis
        except Exception as exc:  # noqa: BLE001 - fall back to memory
            logger.debug("investigation_run_store.redis_unavailable", error_type=type(exc).__name__)
            return None

except ImportError:

    async def _get_redis() -> Any:  # type: ignore[misc]
        return None


def _redis_key(run_id: str) -> str:
    return f"{_KEY_PREFIX}{run_id}"


def _expire_cached_runs(now: float) -> None:
    # Writes use one configured TTL and move to the end. Stage updates keep
    # their original position and expiry, so only the oldest entries need a scan.
    while _MEMORY:
        _, (expires, _) = next(iter(_MEMORY.items()))
        if expires > now:
            return
        _MEMORY.popitem(last=False)


def _cached_run(run_id: str) -> dict[str, Any] | None:
    _expire_cached_runs(time.monotonic())
    entry = _MEMORY.get(run_id)
    return entry[1] if entry else None


def _remember(run_id: str, document: dict[str, Any]) -> None:
    now = time.monotonic()
    _expire_cached_runs(now)
    _MEMORY[run_id] = (now + investigation_settings().run_ttl_seconds, document)
    _MEMORY.move_to_end(run_id)


def clear_memory_for_tests() -> None:
    """Drop the process cache (unit tests only)."""
    _MEMORY.clear()


_LAUNCH_KEYS: dict[str, tuple[float, str]] = {}
_CLAIM_LAUNCH = """
local current = redis.call('GET', KEYS[1])
if current then return current end
redis.call('SET', KEYS[2], ARGV[2], 'EX', ARGV[3])
redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[3])
return ARGV[1]
"""


# Stage publication is a conditional field update, never a whole-run write.
_STAGE_ORDER = {"queued": 0, "recon": 1, "siem_investigate": 2, "forensic": 3, "responder": 4, "report": 5}
_ADVANCE_STAGE = """
if redis.call('GET', KEYS[1]) ~= ARGV[1] then return false end
redis.call('SET', KEYS[1], ARGV[2], 'KEEPTTL')
return true
"""


def _next_stage(current: dict[str, Any] | None, tenant_id: str, stage: str) -> dict[str, Any] | None:
    if (current and current.get("_tenant_owner") == tenant_id
            and current.get("status") in {"running", "pending"}
            and _STAGE_ORDER.get(current.get("stage"), 0) < _STAGE_ORDER[stage]):
        return {**current, "stage": stage}
    return None


async def advance_stage(run_id: str, tenant_id: str, stage: str) -> None:
    """Publish ordered progress for a single owned active run."""
    run_id = progress_key(run_id)
    if stage not in _STAGE_ORDER:
        return
    client = await _get_redis()
    if client is not None:
        try:
            key = _redis_key(run_id)
            raw = await client.get(key)
            if raw is not None:
                current = json.loads(raw)
                updated = _next_stage(current, tenant_id, stage) if isinstance(current, dict) else None
                if not updated or not await client.eval(_ADVANCE_STAGE, 1, key, raw, json.dumps(updated)):
                    return
        except Exception as exc:  # noqa: BLE001
            logger.debug("investigation_run_store.stage_failed", error_type=type(exc).__name__)
    # Re-read after awaiting Redis so a local terminal write wins too.
    if updated := _next_stage(_cached_run(run_id), tenant_id, stage):
        _MEMORY[run_id] = (_MEMORY[run_id][0], updated)


async def record_activity(run_id, tenant_id, stage, event_type, *, operation=None, duration_ms=None,
                          outcome=None, result_count=None, iteration=None):
    """Append bounded display metadata to the owned poll document, preserving its TTL."""
    if not run_id or not tenant_id:
        return
    from typing import get_args

    from app.core.investigation_activity import Outcome
    valid = get_args(Outcome)
    if outcome is not None and outcome not in valid:
        outcome = "rejected"
    timestamp = datetime.now(UTC)
    try:
        event = InvestigationActivity(sequence=1,timestamp=timestamp,stage=stage,event_type=event_type,
            operation=operation,duration_ms=duration_ms,outcome=outcome,result_count=result_count,iteration=iteration)
        attempt = durable_attempt.get()
        if attempt:
            from app.coordinator.queue import append_activity
            pool,row = attempt
            if str(row["id"]) == str(run_id) and str(row["tenant_id"]) == str(tenant_id):
                async with asyncio.timeout(0.5):
                    await append_activity(pool,row,event)
            return
    except Exception as exc:
        logger.debug("investigation_activity_not_recorded", error_type=type(exc).__name__)
        return
    run_id = progress_key(run_id)
    key = _redis_key(str(run_id))
    def append(doc):
        if not doc or doc.get("_tenant_owner") != str(tenant_id) or doc.get("status") not in {"pending", "running"}:
            return None
        events = doc.get("activity") or []
        event.sequence = events[-1]["sequence"] + 1 if events else 1
        return {**doc, "activity": [*events[-63:], event.model_dump(mode="json")]}
    try:
        async with asyncio.timeout(0.25):
            client = await _get_redis()
            if client is not None:
                for _ in range(3):
                    raw = await client.get(key)
                    if raw is None:
                        return
                    updated = append(json.loads(raw))
                    if updated is None:
                        return
                    if await client.eval(_ADVANCE_STAGE, 1, key, raw, json.dumps(updated)):
                        cached = _cached_run(str(run_id))
                        if cached and cached.get("status") not in TERMINAL_STATES:
                            _MEMORY[str(run_id)] = (_MEMORY[str(run_id)][0], updated)
                        return
                return
            updated = append(_cached_run(str(run_id)))
            if updated:
                _MEMORY[str(run_id)] = (_MEMORY[str(run_id)][0], updated)
    except Exception as exc:
        logger.debug("investigation_activity_unavailable", error_type=type(exc).__name__)


async def claim_launch(run_id: str, document: dict[str, Any], resource: str, nonce: UUID | None) -> str:
    """Atomically associate a retry key with the initial run in its tenant and resource."""
    if nonce is None:
        await put_run(run_id, document)
        return run_id
    digest = hashlib.sha256(json.dumps([document["_tenant_owner"], resource, str(nonce)]).encode()).hexdigest()
    key = f"{_KEY_PREFIX}launch:{digest}"
    ttl = investigation_settings().run_ttl_seconds
    if os.getenv("REDIS_URL", "").strip():
        client = await _get_redis()
        if client is None:
            raise RuntimeError("investigation_idempotency_unavailable")
        try:
            winner = await client.eval(_CLAIM_LAUNCH, 2, key, _redis_key(run_id), run_id,
                                       json.dumps(document, default=str), ttl)
        except Exception as exc:
            raise RuntimeError("investigation_idempotency_unavailable") from exc
        if winner == run_id:
            _remember(run_id, dict(document))
        return winner

    now = time.monotonic()
    for expired in [k for k, (expiry, _) in _LAUNCH_KEYS.items() if expiry <= now]:
        del _LAUNCH_KEYS[expired]
    if key in _LAUNCH_KEYS:
        return _LAUNCH_KEYS[key][1]
    _LAUNCH_KEYS[key] = (now + ttl, run_id)
    _remember(run_id, dict(document))
    return run_id


async def put_run(run_id: str, data: dict[str, Any]) -> None:
    """Upsert a run document into memory and Redis."""
    payload = dict(data)
    _remember(run_id, payload)
    client = await _get_redis()
    if client is None:
        return
    try:
        await client.setex(_redis_key(run_id), investigation_settings().run_ttl_seconds, json.dumps(payload, default=str))
    except Exception as exc:  # noqa: BLE001 - memory remains authoritative
        logger.warning("investigation_run_store.put_failed", run_id=run_id, error_type=type(exc).__name__)


async def get_run(run_id: str) -> dict[str, Any] | None:
    """Return a run document, refreshing non-terminal entries from Redis."""
    cached = _cached_run(run_id)
    if cached is not None and cached.get("status") in TERMINAL_STATES:
        return cached
    client = await _get_redis()
    if client is None:
        return _cached_run(run_id)
    try:
        raw = await client.get(_redis_key(run_id))
        data = json.loads(raw) if raw is not None else None
    except Exception as exc:  # noqa: BLE001
        logger.warning("investigation_run_store.get_failed", run_id=run_id, error_type=type(exc).__name__)
        return _cached_run(run_id)
    # A writer can finish while the Redis read is in flight.
    current = _cached_run(run_id)
    if (current and current.get("status") in TERMINAL_STATES) or not isinstance(data, dict):
        return current
    _remember(run_id, data)
    return data


async def update_run(run_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
    """Merge ``patch`` into an existing run and persist. Returns None if missing."""
    current = await get_run(run_id)
    if current is None:
        return None
    if current.get("status") in TERMINAL_STATES:
        return current
    merged = {**current, **patch}
    await put_run(run_id, merged)
    return merged


async def mutate_run(run_id: str, **fields: Any) -> dict[str, Any] | None:
    """Convenience wrapper for keyword field updates."""
    return await update_run(run_id, dict(fields))
