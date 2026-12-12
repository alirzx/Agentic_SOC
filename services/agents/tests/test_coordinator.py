"""Small synthetic fixtures. Integration tests require an explicitly migrated disposable DB."""

import asyncio
import os
from uuid import uuid4

import asyncpg
import pytest
import pytest_asyncio

from app.coordinator.intents import Policy, from_verdict
from app.investigator import ledger


@pytest_asyncio.fixture
async def fixture(monkeypatch):
    url = os.getenv("TKG_TEST_CHAIN_DSN")
    if not url:
        pytest.skip("requires migrated disposable database")
    tenant, alert, run = uuid4(), uuid4(), uuid4()
    async with asyncpg.create_pool(url, min_size=1, max_size=3) as pool:
        monkeypatch.setattr(ledger, "_POOL", pool)
        await pool.execute("INSERT INTO tenants(id,name,slug) VALUES($1,'Queue',$2)", tenant, str(tenant))
        await pool.execute("INSERT INTO alerts(id,tenant_id,title,severity) VALUES($1,$2,'test','high')", alert, tenant)
        yield pool, tenant, alert, run


async def verdict(fixture, **changes):
    pool, tenant, alert, run = fixture
    opts = dict(
        run_id=run,
        alert_id=str(alert),
        tenant_ref=str(tenant),
        alert_summary="test",
        raw_alert={},
        tier="deterministic",
        verdict="true_positive",
        confidence=0.8,
        rationale="test",
        coordinate=True,
    )
    return await ledger.persist_auto_triage(**(opts | changes))


@pytest.mark.asyncio
async def test_transactional_verdict(fixture, monkeypatch):
    pool, tenant, alert, run = fixture

    async def crash(*args):
        raise RuntimeError("interrupted")

    with monkeypatch.context() as m:
        m.setattr("app.coordinator.intents.from_verdict", crash)
        with pytest.raises(ledger.LedgerPersistError):
            await verdict(fixture)
    assert not await pool.fetchval("SELECT 1 FROM investigation_events WHERE run_id=$1", run)
    assert await verdict(fixture)
    assert await verdict(fixture, verdict="benign")
    assert await pool.fetchval("SELECT count(*) FROM investigation_intents WHERE tenant_id=$1", tenant) == 1
    assert await pool.fetchval("SELECT count(*) FROM investigation_events WHERE run_id=$1", run) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("tier", ["cached", "memory", "override", "llm"])
async def test_no_suppressed_intent(fixture, tier):
    assert await verdict(fixture, tier=tier, auto_closed=tier == "llm")
    assert not await fixture[0].fetchval("SELECT 1 FROM investigation_intents WHERE tenant_id=$1", fixture[1])


@pytest.mark.asyncio
async def test_scoped_repair(fixture):
    pool, tenant, alert, run = fixture
    assert await verdict(fixture, coordinate=False)
    async with pool.acquire() as conn, conn.transaction():
        ident = await from_verdict(conn, tenant, run, alert, Policy())
        assert ident and await from_verdict(conn, tenant, run, alert, Policy()) == ident
