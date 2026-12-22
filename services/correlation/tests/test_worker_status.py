from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime

import pytest
from fastapi import HTTPException

from app.safe_db import SafeDbUnavailableError
from app.services.worker_status import CorrelationWorkerStatusStore
from app.worker import CorrelationWorker


class _RecordingConnection:
    def __init__(self) -> None:
        self.executions: list[tuple[str, tuple[object, ...]]] = []

    async def execute(self, query: str, *args: object) -> str:
        self.executions.append((query, args))
        return "OK"


class _RecordingPool:
    def __init__(self) -> None:
        self.connection = _RecordingConnection()

    def acquire(self):
        return _ReadyAcquireContextWithConnection(self.connection)

    async def release(self, connection: object) -> None:
        return None


@pytest.mark.asyncio
async def test_worker_status_store_records_lifecycle_and_sanitizes_errors():
    pool = _RecordingPool()
    store = CorrelationWorkerStatusStore(pool, instance_id="correlation-test")

    await store.mark_started(
        owner="graph_engine",
        worker_enabled=True,
        poll_seconds=60,
        lookback_hours=72,
        runtime_config={"streaming_mode": "enforce", "theta": 3},
    )
    await store.mark_cycle_started(
        runtime_config={"streaming_mode": "enforce", "theta": 3}
    )
    await store.mark_cycle_heartbeat()
    await store.mark_tenant_success(
        uuid.UUID("11111111-1111-1111-1111-111111111111"),
        alerts_claimed=4,
        cases_created=1,
        cases_reused=0,
    )
    await store.mark_cycle_completed(tenant_failures=0)
    await store.mark_tenant_failed(
        uuid.UUID("22222222-2222-2222-2222-222222222222"),
        "database\nline secret",
    )
    await store.mark_cycle_failed("pool\r\nexhausted secret")
    await store.mark_stopped()

    executions = pool.connection.executions
    assert len(executions) == 8

    sql_joined = "\n".join(sql.lower() for sql, _ in executions)
    assert "correlation_worker_status" in sql_joined
    assert "correlation_tenant_status" in sql_joined
    assert "runtime_config" in sql_joined

    serialized_args = repr([args for _, args in executions])
    assert '"streaming_mode":"enforce"' in serialized_args
    assert "database line secret" in serialized_args
    assert "pool\r\nexhausted" not in serialized_args
    assert "pool exhausted secret" in serialized_args


class _TimeoutPool:
    def acquire(self):
        raise asyncio.TimeoutError

    async def release(self, connection: object) -> None:
        return None


class _RecordingStatusStore:
    def __init__(self) -> None:
        self.events: list[tuple[str, object]] = []

    async def mark_cycle_started(
        self, *, runtime_config: dict[str, str | int | bool]
    ) -> bool:
        self.events.append(("started", runtime_config))
        return True

    async def mark_cycle_heartbeat(self) -> bool:
        self.events.append(("heartbeat", None))
        return True

    async def mark_cycle_completed(self, *, tenant_failures: int, error: str | None = None) -> bool:
        self.events.append(("completed", {"tenant_failures": tenant_failures, "error": error}))
        return True

    async def mark_cycle_failed(self, error: object) -> bool:
        self.events.append(("failed", str(error)))
        return True


@pytest.mark.asyncio
async def test_worker_run_cycle_rejects_overlap():
    worker = CorrelationWorker(_TimeoutPool())
    worker._cycle_running = True

    results = await worker.run_cycle()

    assert results == [{"status": "skipped", "reason": "cycle_in_progress"}]


@pytest.mark.asyncio
async def test_worker_run_cycle_records_database_enumeration_failure():
    worker = CorrelationWorker(_TimeoutPool())
    status_store = _RecordingStatusStore()
    worker._status_store = status_store

    with pytest.raises(SafeDbUnavailableError, match="active_tenants"):
        await worker.run_cycle()

    assert any(event[0] == "started" for event in status_store.events)
    assert status_store.events[-1][0] == "failed"


class _ReadyConnection:
    def __init__(self, heartbeat_rows: list[dict] | None = None) -> None:
        self.heartbeat_rows = heartbeat_rows or []

    async def fetchval(self, query: str, *args: object):
        if "count(DISTINCT tenant_id)" in query:
            return 1
        return 1

    async def fetch(self, query: str, *args: object):
        return [dict(row) for row in self.heartbeat_rows]


class _ReadyAcquireContext:
    async def __aenter__(self):
        return _ReadyConnection()

    async def __aexit__(self, exc_type, exc, tb):
        return False


class _ReadyPool:
    def __init__(self, heartbeat_rows: list[dict] | None = None) -> None:
        self.connection = _ReadyConnection(heartbeat_rows)

    def acquire(self):
        return _ReadyAcquireContextWithConnection(self.connection)


class _ReadyAcquireContextWithConnection:
    def __init__(self, connection: _ReadyConnection) -> None:
        self.connection = connection

    async def __aenter__(self):
        return self.connection

    async def __aexit__(self, exc_type, exc, tb):
        return False


@pytest.mark.asyncio
async def test_readyz_disabled_worker_is_explicit(monkeypatch):
    import app.main as main_module

    pool = _ReadyPool()
    main_module.app.state.pool = pool
    main_module.app.state.graph = type("Graph", (), {"enabled": True})()
    monkeypatch.setattr(main_module.settings, "worker_enabled", False)

    payload = await main_module.readyz()
    assert payload["status"] == "disabled"
    assert payload["worker_status"] == "disabled"


@pytest.mark.asyncio
async def test_readyz_started_worker_with_fresh_heartbeat_is_ready(monkeypatch):
    import app.main as main_module

    main_module.app.state.pool = _ReadyPool([
        {
            "status": "started",
            "worker_enabled": True,
            "last_seen_at": datetime.now(UTC),
            "last_success_at": None,
            "last_error": None,
        }
    ])
    main_module.app.state.graph = type("Graph", (), {"enabled": True})()
    monkeypatch.setattr(main_module.settings, "worker_enabled", True)

    payload = await main_module.readyz()

    assert payload["status"] == "ready"
    assert payload["worker_status"] == "started"


@pytest.mark.asyncio
async def test_readyz_degraded_worker_is_unavailable(monkeypatch):
    import app.main as main_module

    main_module.app.state.pool = _ReadyPool([
        {
            "status": "degraded",
            "worker_enabled": True,
            "last_seen_at": datetime.now(UTC),
            "last_success_at": None,
            "last_error": "database unavailable",
        }
    ])
    main_module.app.state.graph = type("Graph", (), {"enabled": True})()
    monkeypatch.setattr(main_module.settings, "worker_enabled", True)

    with pytest.raises(HTTPException) as exc:
        await main_module.readyz()

    assert exc.value.status_code == 503
    assert "degraded" in str(exc.value.detail)
