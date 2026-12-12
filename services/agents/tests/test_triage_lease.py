"""One real connection must support overlapping independent provider calls."""
import asyncio
import os
from uuid import uuid4

import asyncpg
import pytest

from app.investigator import ledger
from app.workers.fused_alert_consumer import CanonicalTriagePending, FusedAlertTriageWorker


@pytest.mark.asyncio
async def test_claim_releases_pool_and_fences_cancelled_owner(monkeypatch):
    url = os.getenv("TKG_TEST_CHAIN_DSN")
    if not url:
        pytest.skip("requires migrated disposable database")
    tid, first, second = uuid4(), uuid4(), uuid4()
    async with asyncpg.create_pool(url, min_size=1, max_size=1) as pool:
        await pool.execute("INSERT INTO tenants(id,name,slug) VALUES($1,'Lease',$2)", tid, str(tid))
        await pool.executemany("""INSERT INTO alerts(id,tenant_id,title,canonical_content_version)
            VALUES($1,$2,'Fixture','splunk-content-v1')""", [(first, tid), (second, tid)])

        async def get_pool():
            return pool

        monkeypatch.setattr(ledger, "get_pool", get_pool)
        worker = FusedAlertTriageWorker(bootstrap_servers="unused")
        started = asyncio.Event()
        owners = []

        async def provider(message):
            owners.append(ledger.triage_owner.get())
            if len(owners) == 1:
                started.set()
                await asyncio.Event().wait()
            return {"ok": True}

        monkeypatch.setattr(worker, "_triage", provider)
        message = dict(tenant_id=str(tid), alert_row_id=str(first), canonical_content_version="splunk-content-v1")
        task = asyncio.create_task(worker.triage(message))
        try:
            await asyncio.wait_for(started.wait(), 2)
            assert pool.get_idle_size() == 1
            assert await asyncio.wait_for(worker.triage(dict(message, alert_row_id=str(second))), 2)
            with pytest.raises(CanonicalTriagePending):
                await worker.triage(message)
        finally:
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        await pool.execute("UPDATE alerts SET triage_lease_until=now() WHERE id=$1", first)
        assert await worker.triage(message)
        assert await pool.fetchval("SELECT triage_ambiguous_reclaims FROM alerts WHERE id=$1", first) == 1
        async with pool.acquire() as conn:
            with pytest.raises(ledger.LedgerPersistError):
                await ledger.finish_triage_claim(conn, tid, first, owners[0])
            with pytest.raises(ledger.LedgerPersistError):
                await ledger.finish_triage_claim(conn, uuid4(), first, owners[-1])
            await ledger.finish_triage_claim(conn, tid, first, owners[-1])

        from uuid import uuid5

        from app.workers.fused_alert_consumer import WORKFLOW_VERSION, _NAMESPACE

        async def record(message):
            assert await ledger.persist_auto_triage(
                run_id=uuid5(_NAMESPACE, f"{first}:{WORKFLOW_VERSION}"), alert_id=str(first),
                tenant_ref=str(tid), alert_summary="Fixture", raw_alert={}, tier="deterministic",
                verdict="needs_review", confidence=0.25, rationale="Synthetic evidence",
            )
            return {"ok": True}

        monkeypatch.setattr(worker, "_triage", record)
        assert await worker.triage(message) == {"ok": True}
        assert (await worker.triage(message))["reason"] == "canonical_verdict_already_persisted"
        assert await pool.fetchval("SELECT count(*) FROM investigation_events WHERE tenant_id=$1", tid) == 1
        assert await pool.fetchval("SELECT triage_lease_owner FROM alerts WHERE id=$1", first) is None
