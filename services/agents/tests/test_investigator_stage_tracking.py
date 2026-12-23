"""Qualify the merged progress contract through the primary Investigator graph."""

import asyncio
import contextlib
import json
from collections import OrderedDict
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.api import investigation_run_store as store
from app.core.cost_telemetry import CostTracker, current_cost_tracker
from app.core.investigation_settings import InvestigationSettings
from app.investigator import orchestrator, siem_agent
from app.investigator.state import InvestigatorState


@pytest.fixture
def graph_fixture(monkeypatch):
    tenant, run_id = uuid4(), uuid4()
    document = {"_tenant_owner": str(tenant), "status": "running", "stage": "queued",
                "pivot": {"related_count": 2}, "recommendations": []}
    monkeypatch.setattr(store, "_MEMORY", OrderedDict())
    store._remember(str(run_id), document)
    monkeypatch.setattr(store, "_get_redis", AsyncMock(return_value=None))
    monkeypatch.setattr(orchestrator, "_GRAPH", None)
    monkeypatch.setattr(orchestrator, "resolve_tenant_for_llm", AsyncMock(return_value=str(tenant)))
    monkeypatch.setattr(orchestrator, "prefetch_context_bundle_dict", AsyncMock(return_value={}))
    monkeypatch.setattr(orchestrator, "async_privacy_context", lambda _: contextlib.nullcontext())
    monkeypatch.setattr(CostTracker, "flush", AsyncMock())
    for name in ("start_run", "record_event", "find_event_id_by_seq", "record_artifact", "complete_run"):
        monkeypatch.setattr(orchestrator.ledger, name, AsyncMock(return_value=tenant))
    return tenant, run_id


def install_stages(monkeypatch, document_key, observed, *, error=None):
    def fake_stage(name):
        async def execute(state_dict):
            state = InvestigatorState.from_dict(state_dict)
            assert str(state.run_id) == document_key
            document = await store.get_run(document_key)
            observed.append((name, document["stage"]))
            current_cost_tracker().record("fixture", 100, 50, 0)
            if name == "forensic" and error:
                if error == "fail":
                    raise RuntimeError("private detail")
                await asyncio.Event().wait()
            if name == "report":
                state.status = "completed"
                state.report_md = "Mock report with provenance"
            return state.to_dict()

        return execute

    async def propose(state, _catalogue):
        assert str(state.run_id) == document_key
        document = await store.get_run(document_key)
        observed.append(("siem_investigate", document["stage"]))
        return {"searches": [{"query": "index=synthetic"}], "summary": "Synthetic SIEM result"}

    monkeypatch.setattr("app.integrations.splunk.inventory.load_inventory", AsyncMock(return_value=None))
    monkeypatch.setattr(siem_agent, "_propose_searches", propose)
    monkeypatch.setattr(siem_agent, "_fallback_searches", lambda *_: [])
    monkeypatch.setattr(siem_agent, "_execute_search", AsyncMock(return_value={"status": "SUCCESS_NO_RESULTS"}))
    for name in ("recon", "forensic", "responder", "report"):
        method = "run_report_writer" if name == "report" else "run_" + name
        monkeypatch.setattr(orchestrator, method, fake_stage(name))


@pytest.mark.asyncio
@pytest.mark.parametrize("streaming", [False, True])
async def test_investigation_stages_once_and_ledger_finalizes_once(graph_fixture, monkeypatch, streaming):
    tenant, run_id = graph_fixture
    observed = []
    install_stages(monkeypatch, str(run_id), observed)
    runner = orchestrator.InvestigatorOrchestrator()
    kwargs = dict(case_id="fixture", alert_summary="fixture", tenant_id=str(tenant), run_id=run_id)
    if streaming:
        async with contextlib.aclosing(runner.stream(**kwargs)) as stream:
            async for event in stream:
                if event["type"] == "done":
                    assert event["run_id"] == str(run_id)
                    assert event["state"]["status"] == "completed"
                    break
            else:
                pytest.fail("Expected a terminal stream event")
    else:
        final = await runner.run(**kwargs)
        assert final.status == "completed"
    assert observed == [(stage, stage) for stage in ("recon", "siem_investigate", "forensic", "responder", "report")]
    orchestrator.ledger.complete_run.assert_awaited_once()
    result = orchestrator.ledger.complete_run.await_args.kwargs
    assert result["run_id"] == run_id and result["tenant_id"] == tenant
    assert (result["total_tokens"], result["model_used"], result["status"]) == (600, "fixture", "completed")
    assert result["total_cost_usd"] > 0
    run = await store.get_run(str(run_id))
    assert run["pivot"] == {"related_count": 2}
    assert [e["event_type"] for e in run["activity"] if e["stage"] == "siem_investigate"] == [
        "stage_started", "stage_completed",
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("mode", "outcome", "error"), [
        ("fail", "failed", "stage_failure"),
        ("stage_deadline", "failed", "stage_deadline"),
        ("run_deadline", "failed", "TimeoutError"),
        ("cancel", "cancelled", "CancelledError"),
    ],
)
async def test_stage_failure_deadlines_and_cancellation_do_not_skip_finalization(
    graph_fixture, monkeypatch, mode, outcome, error,
):
    tenant, run_id = graph_fixture
    observed = []
    install_stages(monkeypatch, str(run_id), observed, error=mode)
    settings = InvestigationSettings().model_copy(update={
        "forensic_seconds": 0 if mode == "stage_deadline" else 30,
        "deadline_seconds": 0.03 if mode == "run_deadline" else 30,
    })
    monkeypatch.setattr(orchestrator, "investigation_settings", lambda: settings)
    task = asyncio.create_task(orchestrator.InvestigatorOrchestrator().run(
        "fixture", "fixture", tenant_id=str(tenant), run_id=run_id,
    ))
    if mode == "cancel":
        async with asyncio.timeout(2):
            while len(observed) < 3:
                await asyncio.sleep(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    elif mode == "run_deadline":
        with pytest.raises(TimeoutError):
            await task
    else:
        assert (await task).error == error
    result = orchestrator.ledger.complete_run.await_args.kwargs
    orchestrator.ledger.complete_run.assert_awaited_once()
    assert (result["status"], result["error"]) == (outcome, error)
    if mode != "run_deadline":
        assert observed == [(stage, stage) for stage in ("recon", "siem_investigate", "forensic")]
        assert result["total_tokens"] == 300
    assert not orchestrator._active_runs


@pytest.mark.asyncio
async def test_stage_update_preserves_metadata_and_cannot_replace_terminal_state(graph_fixture, monkeypatch):
    tenant, run_id = graph_fixture
    key = str(run_id)
    await store.advance_stage(key, "foreign-workspace", "forensic")
    assert (await store.get_run(key))["stage"] == "queued"
    await store.advance_stage(key, str(tenant), "responder")
    await store.advance_stage(key, str(tenant), "recon")
    current = await store.get_run(key)
    assert current["stage"] == "responder"

    redis = AsyncMock()
    redis.get.return_value = json.dumps(current)
    redis.eval.return_value = False  # Simulate terminal persistence between read and CAS.
    monkeypatch.setattr(store, "_get_redis", AsyncMock(return_value=redis))
    await store.advance_stage(key, str(tenant), "report")
    _, _, _, expected, updated = redis.eval.await_args.args
    assert json.loads(expected) == current
    assert json.loads(updated) == {**current, "stage": "report"}
    assert store._cached_run(key)["stage"] == "responder"

    terminal = {**current, "status": "completed", "stage": "done"}
    redis.get.return_value = json.dumps(terminal)
    redis.eval.reset_mock()
    await store.advance_stage(key, str(tenant), "report")
    redis.eval.assert_not_awaited()
    assert (await store.get_run(key))["status"] == "completed"


@pytest.mark.asyncio
async def test_progress_transport_failure_does_not_fail_a_stage(monkeypatch):
    monkeypatch.setattr(store, "advance_stage", AsyncMock(side_effect=RuntimeError("store unavailable")))
    state = InvestigatorState(case_id="fixture", alert_summary="fixture", tenant_id=str(uuid4()))
    node = AsyncMock(return_value=state.to_dict())
    node.__name__ = "synthetic_recon"
    assert await orchestrator._safe_node(node, "recon", "recon_seconds")(state.to_dict()) == state.to_dict()
    node.assert_awaited_once()
