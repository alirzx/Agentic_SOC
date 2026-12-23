"""One real coordinator dispatch with an isolated fixture workflow in this process only."""

import asyncio
import os
from urllib.parse import urlparse
from uuid import UUID, uuid4

import asyncpg
from app.coordinator import queue, runtime
from app.coordinator.intents import Policy
from app.investigator import ledger
from app.investigator.state import InvestigatorState
from app.llm import safe_ainvoke
from app.llm.factory import make_chat_model
from app.privacy.context import async_privacy_context
from app.runtime.engine.dispatch import FIXTURE, ExecutionError, evaluation
from langchain_core.messages import HumanMessage, SystemMessage


async def workflow(row, *args):
    assert str(row["tenant_id"]) == FIXTURE
    async with async_privacy_context(FIXTURE):
        try:
            await safe_ainvoke(
                make_chat_model("summary", workload="summary", max_tokens=512),
                [SystemMessage(content="Test"), HumanMessage(content="A03 projection host=canary.corp.example")],
            )
        except ExecutionError as exc:
            assert exc.code in ("unavailable", "unknown")
            print("interrupted", exc.code, flush=True)
        else:
            raise AssertionError("missed interrupt")
    # Simulate a domain fallback after transport loss. This MUST NOT publish.
    return InvestigatorState(
        run_id=row["id"], case_id=str(row["subject_id"]), tenant_id=FIXTURE, status="completed", report_md="Stale fixture"
    )


async def main():
    dsn = os.environ["DATABASE_URL"].replace("postgresql+asyncpg:", "postgresql:")
    assert os.environ["AISOC_ENV"] == "test" and urlparse(dsn).hostname == "db"
    assert os.environ["AISOC_PRIVACY_REMOTE_URL"] == "http://gateway:8484"
    tenant, alert = UUID(FIXTURE), uuid4()
    os.environ["AISOC_INVESTIGATION_WORKSPACES"] = '{"' + FIXTURE + '":"coordinate"}'
    os.environ["AISOC_INVESTIGATION_COORDINATOR_ENABLED"] = "1"
    policy = Policy()
    async with asyncpg.create_pool(dsn, min_size=1, max_size=3) as pool:
        ledger._POOL = pool
        await pool.execute("INSERT INTO tenants(id,name,slug) VALUES($1,'Synthetic',$2) ON CONFLICT (id) DO NOTHING", tenant, FIXTURE)
        await pool.execute("INSERT INTO alerts(id,tenant_id,title,severity) VALUES($1,$2,'test','high')", alert, tenant)
        assert await ledger.persist_auto_triage(
            run_id=uuid4(),
            alert_id=str(alert),
            tenant_ref=FIXTURE,
            alert_summary="test",
            raw_alert={},
            tier="deterministic",
            verdict="true_positive",
            confidence=0.8,
            rationale="test",
            coordinate=True,
        )
        runtime.investigate = workflow
        async with evaluation(FIXTURE, FIXTURE) as run:
            row = await queue.claim(pool, policy, tenant)
            assert row["subject_id"] == alert
            await runtime.process(pool, row, policy)
            await runtime.process(pool, await queue.claim(pool, policy, tenant, executor=True), policy)
            assert run.uncertain and run.attempts == 1 and run.events[-1].state == "unknown"
        assert await pool.fetchval(
            "SELECT execution='failed' AND reason='unknown_completion' AND owner IS NULL AND attempts=1 "
            "FROM investigation_intents WHERE id=$1",
            row["id"],
        )
        assert not await pool.fetchval("SELECT 1 FROM investigation_artifacts WHERE run_id=$1", row["id"])
        assert not await queue.claim(pool, policy, tenant)
        print("PASS durable fence, no publication or retry")


asyncio.run(main())
