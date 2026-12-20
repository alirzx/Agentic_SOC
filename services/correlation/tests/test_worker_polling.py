from __future__ import annotations

import uuid

import pytest

from app import worker as worker_module
from app.safe_db import _current_tenant_id


@pytest.mark.asyncio
async def test_next_poll_uses_busy_interval_for_pending_work_per_tenant(monkeypatch):
    tenant_ids = [
        uuid.UUID("00000000-0000-0000-0000-000000000001"),
        uuid.UUID("00000000-0000-0000-0000-000000000002"),
    ]
    monkeypatch.setattr(worker_module, "active_tenants", _returning(tenant_ids))
    monkeypatch.setattr(worker_module.settings, "busy_poll_interval_seconds", 5.0)
    observed_tenants: list[str] = []

    async def fake_safe_fetch(pool, query, *args, **kwargs):
        tenant_id = str(args[2])
        observed_tenants.append(tenant_id)
        assert _current_tenant_id.get() == tenant_id
        assert "alert.tenant_id=$3" in query
        return [{"work_kind": 1}] if tenant_id == str(tenant_ids[1]) else []

    monkeypatch.setattr(worker_module, "safe_fetch", fake_safe_fetch)
    worker = worker_module.CorrelationWorker(object())

    assert await worker.next_poll_seconds() == 5.0
    assert observed_tenants == [str(tenant_ids[0]), str(tenant_ids[1])]


@pytest.mark.asyncio
async def test_next_poll_uses_idle_interval_when_no_tenant_has_pending_work(monkeypatch):
    tenant_ids = [uuid.UUID("00000000-0000-0000-0000-000000000001")]
    monkeypatch.setattr(worker_module, "active_tenants", _returning(tenant_ids))
    monkeypatch.setattr(worker_module.settings, "poll_interval_seconds", 60)
    scopes: list[str | None] = []

    async def fake_safe_fetch(pool, query, *args, **kwargs):
        scopes.append(_current_tenant_id.get())
        return []

    monkeypatch.setattr(worker_module, "safe_fetch", fake_safe_fetch)
    worker = worker_module.CorrelationWorker(object())

    assert await worker.next_poll_seconds() == 60.0
    assert scopes == [str(tenant_ids[0])]


@pytest.mark.asyncio
async def test_next_poll_uses_busy_interval_after_cycle_claimed_alerts(monkeypatch):
    monkeypatch.setattr(worker_module.settings, "busy_poll_interval_seconds", 5.0)
    worker = worker_module.CorrelationWorker(object())

    assert await worker.next_poll_seconds(cycle_claimed=True) == 5.0


@pytest.mark.asyncio
async def test_run_forever_forwards_claimed_work_to_next_poll(monkeypatch):
    worker = worker_module.CorrelationWorker(object())
    poll_decisions: list[bool] = []

    async def no_op():
        return True

    async def run_productive_cycle():
        worker.stop()
        return [{"tenant_id": "00000000-0000-0000-0000-000000000001", "claimed": 14}]

    async def record_poll_decision(*, cycle_claimed=False):
        poll_decisions.append(cycle_claimed)
        return 5.0

    monkeypatch.setattr(worker, "mark_lifecycle_start", no_op)
    monkeypatch.setattr(worker, "mark_lifecycle_stop", no_op)
    monkeypatch.setattr(worker, "run_cycle", run_productive_cycle)
    monkeypatch.setattr(worker, "next_poll_seconds", record_poll_decision)

    await worker.run_forever()

    assert poll_decisions == [True]


def _returning(value):
    async def _inner(_pool):
        return value

    return _inner
