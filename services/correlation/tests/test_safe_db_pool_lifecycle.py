import asyncio
from pathlib import Path

import asyncpg
import pytest

from app.safe_db import (
    SafeDbUnavailableError,
    safe_execute,
    safe_fetch,
    safe_transaction,
)


SAFE_DB = Path(__file__).resolve().parents[1] / "app/safe_db.py"
MAIN = Path(__file__).resolve().parents[1] / "app/main.py"
DB = Path(__file__).resolve().parents[1] / "app/db.py"
CONFIG = Path(__file__).resolve().parents[1] / "app/core/config.py"


def test_pool_is_small_and_recycles_idle_connections():
    database = DB.read_text(encoding="utf-8")
    config = CONFIG.read_text(encoding="utf-8")

    assert "max_inactive_connection_lifetime=60" in database
    assert "command_timeout=60" in database
    assert "idle_in_transaction_session_timeout" in database
    assert "statement_timeout" in database
    assert "db_pool_min" in config
    assert "AISOC_CORRELATION_DB_POOL_MIN" in config
    assert "db_acquire_timeout_seconds" in config


def test_safe_db_uses_settings_and_has_no_manual_release_logic():
    source = SAFE_DB.read_text(encoding="utf-8")
    main = MAIN.read_text(encoding="utf-8")

    assert "settings.db_acquire_timeout_seconds" in source
    assert "os.getenv" not in source
    assert "asyncio.shield" not in source
    assert "pool.release" not in source
    assert "await pool.terminate()" not in main
    assert "pool.terminate()" in main


class _FailingAcquirePool:
    def acquire(self):
        raise asyncio.TimeoutError


@pytest.mark.asyncio
async def test_timeout_waiting_for_a_connection_raises():
    with pytest.raises(SafeDbUnavailableError, match="active_tenants"):
        await safe_fetch(_FailingAcquirePool(), "SELECT 1", operation_name="active_tenants")


class _SyntaxErrorConnection:
    async def execute(self, query, *args):
        raise asyncpg.exceptions.PostgresSyntaxError("syntax error")

    def transaction(self):
        return _SyntaxErrorTransaction()


class _SyntaxErrorTransaction:
    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


class _SyntaxErrorPool:
    class _Ctx:
        async def __aenter__(self):
            return _SyntaxErrorConnection()

        async def __aexit__(self, exc_type, exc, tb):
            return False

    def acquire(self):
        return self._Ctx()


@pytest.mark.asyncio
async def test_sql_errors_are_raised_as_is_not_wrapped_or_retried():
    with pytest.raises(asyncpg.exceptions.PostgresSyntaxError):
        await safe_execute(_SyntaxErrorPool(), "UPDATE alerts SET x=1", operation_name="bad_sql")
    with pytest.raises(asyncpg.exceptions.PostgresSyntaxError):
        await safe_transaction(
            _SyntaxErrorPool(),
            lambda conn: conn.execute("UPDATE alerts SET x=1"),
            operation_name="bad_tx",
        )


class _DroppedConnection:
    def __init__(self):
        self.calls = 0

    async def execute(self, query, *args):
        self.calls += 1
        raise asyncpg.ConnectionDoesNotExistError("connection is closed")


class _DropOncePool:
    class _Ctx:
        def __init__(self, conn):
            self.conn = conn

        async def __aenter__(self):
            return self.conn

        async def __aexit__(self, exc_type, exc, tb):
            return False

    def __init__(self):
        self.connections = []

    def acquire(self):
        conn = _DroppedConnection()
        self.connections.append(conn)
        return self._Ctx(conn)


@pytest.mark.asyncio
async def test_connection_errors_are_retried_once():
    pool = _DropOncePool()

    with pytest.raises(SafeDbUnavailableError, match="write"):
        await safe_execute(pool, "UPDATE alerts SET x=1", operation_name="write")

    assert len(pool.connections) == 2
    assert all(conn.calls == 1 for conn in pool.connections)
