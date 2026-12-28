from pathlib import Path
from collections import OrderedDict
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.memory import institutional, outcomes
from app.core import cost_telemetry


@pytest.mark.asyncio
async def test_feedback_requires_durable_write(monkeypatch):
    monkeypatch.setattr(institutional, "_get_pool", AsyncMock(return_value=None))
    monkeypatch.setattr(institutional, "_FALLBACK", {})
    await outcomes.record_outcome("a", "sample", disposition="needs_review", confidence=.5)
    assert not await outcomes.record_analyst_feedback("a", "sample", feedback="good")
    assert await outcomes.lookup_prior("b", "sample") is None


@pytest.mark.asyncio
async def test_raw_memory_insert_generates_id(monkeypatch):
    pool = MagicMock()
    conn = AsyncMock()
    pool.acquire.return_value.__aenter__.return_value = conn
    monkeypatch.setattr(institutional, "_get_pool", AsyncMock(return_value=pool))
    assert await institutional.institutional_set("a", "sample", {})
    sql, tenant, key, *_ = conn.execute.await_args.args
    assert "gen_random_uuid()" in sql and "ON CONFLICT (tenant_id, key)" in sql
    assert "override_reason, created_at)" in sql and "$5, $6, now())" in sql
    assert (tenant, key) == ("a", "sample")


def test_manual_task_and_suppression_use_pg16_uuid():
    sql = (Path(institutional.__file__).parents[1] / "investigator" / "ledger.py").read_text()
    assert "uuid_generate_v4()" not in sql


@pytest.mark.asyncio
async def test_durable_triage_captures_legacy_verdict_and_replay_keeps_the_original(monkeypatch):
    import json
    from uuid import uuid4

    from app.investigator import ledger

    tenant, run, alert = uuid4(), uuid4(), uuid4()
    pool = MagicMock()
    conn = MagicMock()
    conn.execute = AsyncMock(side_effect=[
        "SELECT 1", "INSERT 0 1", "INSERT 0 1", "UPDATE 1", "UPDATE 1",
        "SELECT 1", "INSERT 0 0", "INSERT 0 0",
    ])
    pool.acquire.return_value.__aenter__.return_value = conn
    monkeypatch.setattr(ledger, "get_pool", AsyncMock(return_value=pool))
    monkeypatch.setattr(ledger, "_resolve_tenant_id", AsyncMock(return_value=tenant))
    args = dict(run_id=run, alert_id=str(alert), tenant_ref=str(tenant), alert_summary="Fixture",
                raw_alert={}, tier="deterministic", confidence=0, rationale="Fixture")

    assert await ledger.persist_auto_triage(**args, verdict="likely_benign")
    payload = json.loads(conn.execute.await_args_list[2].args[6])
    assert payload["verdict"] == "likely_benign"
    assert payload["canonical_verdict"] == "benign"
    assert payload["confidence"] == 0 and payload["model_version"] is None
    assert await ledger.persist_auto_triage(**args, verdict="true_positive")
    assert not any("UPDATE" in call.args[0] for call in conn.execute.await_args_list[5:])


def test_run_usage_reaches_ledger():
    tracker = cost_telemetry.CostTracker("run", "tenant")
    tracker.record("fixture", 29401, 20351, 1)
    assert tracker.ledger_usage() == dict(total_tokens=49752, total_cost_usd=0.070103, model_used="fixture")
    tracker.record("another", 1, 2, 3)
    assert tracker.ledger_usage()["model_used"] == "multiple"


@pytest.mark.asyncio
async def test_stale_running_cache_reads_terminal_redis(monkeypatch):
    from app.api import investigation_run_store as store
    monkeypatch.setattr(store, "_MEMORY", OrderedDict())
    store._remember("run", {"status": "running", "_tenant_owner": "a"})
    client = AsyncMock()
    client.get.return_value = '{"status":"completed","_tenant_owner":"a"}'
    monkeypatch.setattr(store, "_get_redis", AsyncMock(return_value=client))
    assert (await store.get_run("run"))["status"] == "completed"


@pytest.mark.asyncio
async def test_repeated_flush_keeps_original_call_id(monkeypatch):
    import json

    tracker = cost_telemetry.CostTracker("run", "tenant")
    pool = MagicMock()
    conn = AsyncMock()
    pool.acquire.return_value.__aenter__.return_value = conn
    monkeypatch.setattr(cost_telemetry, "_get_pool", AsyncMock(return_value=pool))
    tracker.record("fixture", 8, 13, 1)
    await tracker.flush()
    tracker.record("fixture", 2, 3, 1)
    await tracker.flush()
    first, second = conn.execute.await_args_list
    assert "JOIN accepted USING (call_id)" in second.args[0]
    original, additional = json.loads(second.args[3])
    assert [original] == json.loads(first.args[3])
    assert additional["call_id"] != original["call_id"]


@pytest.mark.parametrize("content", ["hello", "هشدار", '{"facts":["α","α"]}'])
def test_recon_reconciles_reliable_usage_once(content):
    from types import SimpleNamespace
    from app.integrations.tkg.budget import ModelBudget
    from app.integrations.tkg.tools import Limits

    budget = ModelBudget(Limits(max_cost_usd=1))
    reconcile = budget.admit("gpt-4o-mini", [SimpleNamespace(content=content)], final=True)
    reserved = budget.tokens
    reconcile(SimpleNamespace(usage_metadata={"input_tokens": 3}))
    assert budget.tokens == reserved == budget.admitted_tokens
    response = SimpleNamespace(usage_metadata={"input_tokens": 3, "output_tokens": 8, "total_tokens": 11,
                                                "output_token_details": {"reasoning": 5}})
    reconcile(response)
    reconcile(response)
    assert budget.tokens == budget.reported_tokens == 11
    assert budget.provider_calls == budget.reported_calls == 1


def test_startup_rejects_invalid_enabled_recon(monkeypatch):
    from app.integrations.tkg.tools import validate_recon_configuration
    monkeypatch.setenv("AISOC_TKG_RECON_TIMEOUT_SECONDS", "480")
    monkeypatch.setenv("AISOC_TKG_RECON_ENABLED", "false")
    validate_recon_configuration()
    monkeypatch.setenv("AISOC_TKG_RECON_ENABLED", "true")
    with pytest.raises(ValueError, match="timeout_seconds"):
        validate_recon_configuration()


@pytest.mark.asyncio
async def test_cost_distinguishes_missing_reported_zero_and_unsplit(monkeypatch):
    monkeypatch.setattr(cost_telemetry, "_get_pool", AsyncMock(return_value=None))
    async with cost_telemetry.CostTracker("run", "tenant") as tracker:
        def call(usage):
            return cost_telemetry.record_llm_call({"usage": usage}, model="fixture", latency_ms=1)

        assert not call(None).usage_reported
        assert tracker.ledger_usage()["total_tokens"] is None
        assert call({"total_tokens": 40}).usage_reported
        assert tracker.ledger_usage()["total_tokens"] == 40
        assert tracker.ledger_usage()["total_cost_usd"] is None
        assert call({"input_tokens": 0, "output_tokens": 0}).priced_usage
        assert tracker.ledger_usage()["total_cost_usd"] == 0


def test_explicit_recon_limits_override_deep_case(monkeypatch):
    from app.integrations.tkg.tools import Limits

    monkeypatch.setenv("AISOC_TKG_RECON_PROFILE", "deep_case")
    monkeypatch.setenv("AISOC_TKG_RECON_MAX_PLANNER_OUTPUT_TOKENS", "1536")
    monkeypatch.setenv("AISOC_TKG_RECON_HISTORY_CONTEXT_TOKENS", "")
    limits = Limits()
    assert limits.max_planner_output_tokens == 1536
    assert limits.assessment_reserved_input == 13000


def test_workspace_capacity_is_independent_and_released(monkeypatch):
    from types import SimpleNamespace
    from app.investigator import orchestrator

    monkeypatch.setattr(orchestrator, "investigation_settings",
                        lambda: SimpleNamespace(concurrent_runs_per_workspace=1))
    with orchestrator._workspace_slot("a"):
        with orchestrator._workspace_slot("b"):
            with pytest.raises(RuntimeError, match="workspace_investigation_capacity"):
                with orchestrator._workspace_slot("a"):
                    pytest.fail("must deny overlapping third execution")
    assert not orchestrator._active_runs


@pytest.mark.asyncio
async def test_overall_stream_deadline_closes_graph():
    import asyncio
    from app.investigator.orchestrator import _bounded_graph_events

    closed = False

    async def graph():
        nonlocal closed
        try:
            await asyncio.Event().wait()
            yield None
        finally:
            closed = True

    with pytest.raises(TimeoutError):
        await anext(_bounded_graph_events(graph(), asyncio.get_running_loop().time()))
    assert closed


@pytest.mark.asyncio
async def test_launch_key_deduplicates_only_same_tenant_and_resource(monkeypatch):
    import asyncio
    from uuid import uuid4
    from app.api import investigation_run_store as store

    monkeypatch.delenv("REDIS_URL", raising=False)
    monkeypatch.setattr(store, "_LAUNCH_KEYS", {})
    monkeypatch.setattr(store, "_MEMORY", OrderedDict())
    nonce = uuid4()
    owner = {"_tenant_owner": "a", "status": "running"}
    winners = await asyncio.gather(
        store.claim_launch("a1", owner, "case/one", nonce),
        store.claim_launch("a2", owner, "case/one", nonce),
        store.claim_launch("b1", {**owner, "_tenant_owner": "b"}, "case/one", nonce),
        store.claim_launch("a3", owner, "alert/one", nonce),
    )
    assert winners == ["a1", "a1", "b1", "a3"]


@pytest.mark.asyncio
async def test_case_poll_recovers_terminal_ledger_over_running_cache(monkeypatch):
    from uuid import uuid4
    from app.api import investigate
    from app.investigator import ledger

    workspace = uuid4()
    cached = {"status": "running", "_tenant_owner": str(workspace), "case_id": "case"}
    monkeypatch.setattr(investigate.run_store, "get_run", AsyncMock(return_value=cached))
    put = AsyncMock()
    monkeypatch.setattr(investigate.run_store, "put_run", put)
    monkeypatch.setattr(ledger, "fetch_run", AsyncMock(return_value={
        "status": "completed", "tenant_id": workspace, "case_id": "case", "report_md": "saved",
    }))
    assert (await investigate._load_run_or_404(str(uuid4())))["report_md"] == "saved"
    put.assert_not_awaited()


@pytest.mark.asyncio
async def test_realtime_auth_failure_is_reported_without_blocking_polling(monkeypatch):
    import httpx
    from app.api import investigate

    request = httpx.Request("POST", "http://realtime:4000/internal/agent-event")
    response = httpx.Response(401, request=request, text="private error")
    client = AsyncMock()
    client.post.return_value = response
    factory = MagicMock()
    factory.return_value.__aenter__.return_value = client
    logger = MagicMock()
    monkeypatch.setattr(investigate.httpx, "AsyncClient", factory)
    monkeypatch.setattr(investigate, "logger", logger)
    monkeypatch.setattr(investigate, "_REALTIME_URL", "http://realtime:4000")
    monkeypatch.setattr(investigate, "_INTERNAL_TOKEN", "fixture")
    await investigate._emit_event("run", "tenant", {"kind": "completed"})
    assert client.post.await_args.args == (str(request.url),)
    assert client.post.await_args.kwargs["headers"]["x-internal-token"] == "fixture"
    logger.warning.assert_called_once_with("realtime_emit_skipped", error_category="HTTPStatusError")


@pytest.mark.asyncio
async def test_alert_ledger_recovery_keeps_originating_alert_when_run_pivots(monkeypatch):
    from uuid import uuid4
    from app.api.alert_investigate import _hydrate_from_ledger
    from app.investigator import ledger

    alert, case = uuid4(), uuid4()
    monkeypatch.setattr(ledger, "fetch_run", AsyncMock(return_value={
        "status": "completed", "tenant_id": uuid4(), "source_alert_id": str(alert),
        "case_id": case, "report_md": "saved",
    }))
    result = await _hydrate_from_ledger(str(uuid4()))
    assert (result["alertId"], result["caseId"], result["findings"]) == (str(alert), str(case), "saved")


@pytest.mark.asyncio
async def test_cost_flush_only_reports_acknowledged_aggregate_persistence(monkeypatch):
    tracker = cost_telemetry.CostTracker("run", "tenant")
    pool = MagicMock()
    conn = AsyncMock()
    pool.acquire.return_value.__aenter__.return_value = conn
    monkeypatch.setattr(cost_telemetry, "_get_pool", AsyncMock(return_value=pool))
    logger = MagicMock()
    monkeypatch.setattr(cost_telemetry, "logger", logger)

    assert await tracker.flush() is None
    conn.execute.assert_not_awaited()
    tracker.record("fixture", 2, 3, 1)
    conn.execute.side_effect = [RuntimeError("private diagnostic"), "INSERT 0 1", "INSERT 0 0"]
    assert await tracker.flush() is False
    assert logger.info.call_args.kwargs["aggregate_persisted"] is False
    assert await tracker.flush() is True
    assert await tracker.flush() is True
    calls = conn.execute.await_args_list
    assert calls[0].args[1:] == calls[1].args[1:] == calls[2].args[1:]
    assert "private diagnostic" not in str(logger.warning.call_args)


@pytest.mark.asyncio
async def test_coordinator_generation_reaches_realtime(monkeypatch):
    from app.api import investigate
    from app.coordinator import runtime

    factory = MagicMock()
    client = AsyncMock()
    client.post.return_value = MagicMock()
    factory.return_value.__aenter__.return_value = client
    monkeypatch.setattr(investigate.httpx, "AsyncClient", factory)
    await runtime.notify(dict(id="run", tenant_id="tenant", generation=3), "completed")
    assert client.post.await_args.kwargs["json"]["generation"] == 3


@pytest.mark.asyncio
async def test_hunt_missing_corpus_or_production_telemetry(monkeypatch):
    from app.hunt import scheduler

    monkeypatch.setenv("AISOC_ENV", "production")
    monkeypatch.setattr(scheduler, "sync_catalog", AsyncMock())
    monkeypatch.setattr(scheduler, "record_run", AsyncMock())
    corpus = MagicMock()
    for count in (0, 2):
        corpus.reload.return_value = count
        instance = scheduler.HuntScheduler(corpus=corpus)
        await instance.start()
        assert not instance._scheduler.running
        assert (await instance.run_one("fixture"))["error"] == "telemetry_unavailable"
    scheduler.record_run.assert_not_awaited()
