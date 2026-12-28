"""Redis-backed Copilot transcripts.

The chat process keeps a memory cache, but a restart or a second worker
would otherwise drop Recent and reject the next turn. Redis is the shared
copy. A missing Redis leaves the memory cache in place.
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from typing import Any

import structlog

logger = structlog.get_logger()

_TTL_SECONDS = 60 * 60 * 24 * 30
_redis: Any = None


def _score(updated_at: str | None) -> float:
    if not updated_at:
        return 0.0
    try:
        parsed = datetime.fromisoformat(updated_at.replace("Z", "+00:00"))
    except ValueError:
        return 0.0
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.timestamp()


async def _client() -> Any:
    global _redis
    if _redis is not None:
        return _redis
    url = os.environ.get("REDIS_URL", "").strip()
    if not url:
        return None
    try:
        import redis.asyncio as aioredis
    except ImportError:
        return None
    try:
        client = aioredis.from_url(
            url,
            decode_responses=True,
            socket_connect_timeout=2,
            socket_timeout=2,
        )
        await client.ping()
        _redis = client
        return _redis
    except Exception as exc:  # noqa: BLE001 — chat must work without Redis
        logger.warning("copilot.redis_unavailable", error_category=type(exc).__name__)
        return None


def _conv_key(owner: str, conversation_id: str) -> str:
    return f"aisoc:copilot:conv:{owner}:{conversation_id}"


def _index_key(owner: str) -> str:
    return f"aisoc:copilot:index:{owner}"


async def save_conversation(conversation: dict[str, Any]) -> None:
    client = await _client()
    if client is None:
        return
    owner = str(conversation.get("owner") or "")
    conversation_id = str(conversation.get("id") or "")
    if not owner or not conversation_id:
        return
    try:
        payload = json.dumps(conversation, ensure_ascii=False, default=str)
        await client.set(_conv_key(owner, conversation_id), payload, ex=_TTL_SECONDS)
        await client.zadd(_index_key(owner), {conversation_id: _score(conversation.get("updatedAt"))})
        await client.expire(_index_key(owner), _TTL_SECONDS)
    except Exception as exc:  # noqa: BLE001
        logger.warning("copilot.redis_save_failed", error_category=type(exc).__name__)


async def load_conversation(owner: str, conversation_id: str) -> dict[str, Any] | None:
    client = await _client()
    if client is None:
        return None
    try:
        raw = await client.get(_conv_key(owner, conversation_id))
    except Exception as exc:  # noqa: BLE001
        logger.warning("copilot.redis_load_failed", error_category=type(exc).__name__)
        return None
    if not raw:
        return None
    try:
        loaded = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(loaded, dict) or loaded.get("owner") != owner:
        return None
    return loaded


async def list_conversations(owner: str, limit: int) -> list[dict[str, Any]]:
    client = await _client()
    if client is None:
        return []
    try:
        ids = await client.zrevrange(_index_key(owner), 0, max(limit, 1) - 1)
    except Exception as exc:  # noqa: BLE001
        logger.warning("copilot.redis_list_failed", error_category=type(exc).__name__)
        return []
    found: list[dict[str, Any]] = []
    for conversation_id in ids:
        loaded = await load_conversation(owner, str(conversation_id))
        if loaded is not None:
            found.append(loaded)
    return found
