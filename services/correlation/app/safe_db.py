"""Small database helpers for the correlation service.

The engine is single-threaded and uses one small asyncpg pool (see ``app.db``).
Queries run one at a time through ``async with pool.acquire()``. Only
connection-level errors are retried, once; SQL errors and timeouts are raised
as ``SafeDbUnavailableError`` immediately so bugs are not hidden.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from contextvars import ContextVar
from typing import Any, AsyncIterator, Awaitable, Callable, TypeVar

import asyncpg
import structlog

from app.core.config import settings

logger = structlog.get_logger()

T = TypeVar("T")

_current_tenant_id: ContextVar[str | None] = ContextVar(
    "correlation_current_tenant_id",
    default=None,
)


@asynccontextmanager
async def tenant_db_scope(tenant_id: Any) -> AsyncIterator[None]:
    """Bind correlation database operations to one tenant for the active task."""
    token = _current_tenant_id.set(str(tenant_id))
    try:
        yield
    finally:
        _current_tenant_id.reset(token)


# Errors that mean "the connection is unusable", not "the SQL is wrong".
_CONNECTION_ERRORS = (
    asyncpg.PostgresConnectionError,
    asyncpg.InterfaceError,
    ConnectionError,
    OSError,
)


class SafeDbUnavailableError(RuntimeError):
    """A database operation could not complete because the connection failed."""

    def __init__(self, operation_name: str, detail: str) -> None:
        sanitized = str(detail).replace("\r", " ").replace("\n", " ")[:200]
        super().__init__(
            f"database operation '{operation_name}' unavailable: {sanitized}"
        )
        self.operation_name = operation_name
        self.detail = sanitized


def _short(exc: BaseException) -> str:
    return str(exc).replace("\r", " ").replace("\n", " ")[:200]


@asynccontextmanager
async def _connection(pool: Any) -> AsyncIterator[Any]:
    """Yield a connection from the pool, or the given connection directly.

    If the task is cancelled while a query runs, the connection is terminated
    so the pool does not reuse a half-cancelled connection.
    """
    if not hasattr(pool, "acquire"):
        yield pool
        return
    async with pool.acquire() as conn:
        tenant_id = _current_tenant_id.get()
        if tenant_id is not None:
            await conn.execute(
                "SELECT set_config('app.current_tenant_id', $1, false)",
                tenant_id,
            )
        cancelled = False
        try:
            yield conn
        except asyncio.CancelledError:
            cancelled = True
            terminate = getattr(conn, "terminate", None)
            if callable(terminate):
                terminate()
            raise
        finally:
            if tenant_id is not None and not cancelled:
                await conn.execute(
                    "SELECT set_config('app.current_tenant_id', '', false)",
                )


async def _run(
    operation_name: str,
    operation: Callable[[], Awaitable[T]],
) -> T:
    async def attempt() -> T:
        try:
            async with asyncio.timeout(settings.db_acquire_timeout_seconds):
                return await operation()
        except TimeoutError as exc:
            logger.error("db.timeout", operation=operation_name)
            raise SafeDbUnavailableError(
                operation_name, f"timed out after {settings.db_acquire_timeout_seconds}s"
            ) from exc

    try:
        return await attempt()
    except _CONNECTION_ERRORS as first_error:
        logger.warning(
            "db.connection_retry",
            operation=operation_name,
            error_type=type(first_error).__name__,
            error=_short(first_error),
        )
        await asyncio.sleep(0.5)
        try:
            return await attempt()
        except _CONNECTION_ERRORS as exc:
            logger.error(
                "db.unavailable",
                operation=operation_name,
                error_type=type(exc).__name__,
                error=_short(exc),
            )
            raise SafeDbUnavailableError(operation_name, _short(exc)) from exc


async def safe_fetch(
    pool: Any,
    query: str,
    *args: Any,
    operation_name: str = "fetch",
) -> list[Any]:
    """Fetch rows from the database."""

    async def _fetch() -> list[Any]:
        async with _connection(pool) as conn:
            return list(await conn.fetch(query, *args))

    return await _run(operation_name, _fetch)


async def safe_execute(
    pool: Any,
    query: str,
    *args: Any,
    operation_name: str = "execute",
) -> bool:
    """Execute one statement."""

    async def _execute() -> None:
        async with _connection(pool) as conn:
            await conn.execute(query, *args)

    await _run(operation_name, _execute)
    return True


async def safe_executemany(
    pool: Any,
    query: str,
    args_list: list[Any],
    operation_name: str = "executemany",
) -> bool:
    """Execute one statement for many parameter sets."""

    async def _executemany() -> None:
        async with _connection(pool) as conn:
            await conn.executemany(query, args_list)

    await _run(operation_name, _executemany)
    return True


async def safe_transaction(
    pool: Any,
    operation: Callable[[Any], Awaitable[None]],
    operation_name: str = "transaction",
) -> bool:
    """Run an operation inside one transaction."""

    async def _transaction() -> None:
        async with _connection(pool) as conn:
            async with conn.transaction():
                await operation(conn)

    await _run(operation_name, _transaction)
    return True


__all__ = [
    "SafeDbUnavailableError",
    "tenant_db_scope",
    "safe_fetch",
    "safe_execute",
    "safe_executemany",
    "safe_transaction",
]
