"""asyncpg pool helpers for the correlation engine."""

from __future__ import annotations

import asyncpg

from app.core.config import settings


async def _init_connection(conn: asyncpg.Connection) -> None:
    """Set per-connection guards so a stuck query cannot hold the pool."""
    await conn.execute("SELECT 1")
    await conn.execute("SET idle_in_transaction_session_timeout = '90s'")
    await conn.execute("SET statement_timeout = '60s'")


async def create_pool() -> asyncpg.Pool:
    """Create the engine's connection pool.

    The engine is one background worker that runs queries one at a time. The
    heartbeat task and the HTTP endpoints need a few more connections, so the
    pool stays small. Idle connections are recycled after 60 seconds to avoid
    sockets the server already closed.
    """
    return await asyncpg.create_pool(
        dsn=settings.asyncpg_dsn,
        min_size=settings.db_pool_min,
        max_size=settings.db_pool_max,
        command_timeout=60,
        max_inactive_connection_lifetime=60,
        server_settings={
            "application_name": "aisoc-correlation",
            "jit": "off",
        },
        init=_init_connection,
    )


__all__ = ["create_pool"]
