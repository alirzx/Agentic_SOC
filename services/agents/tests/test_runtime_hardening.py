from pathlib import Path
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
    assert (tenant, key) == ("a", "sample")


def test_manual_task_and_suppression_use_pg16_uuid():
    sql = (Path(institutional.__file__).parents[1] / "investigator" / "ledger.py").read_text()
    assert "uuid_generate_v4()" not in sql


def test_run_usage_reaches_ledger():
    tracker = cost_telemetry.CostTracker("run", "tenant")
    tracker.record("fixture", 29401, 20351, 1)
    assert tracker.ledger_usage() == dict(total_tokens=49752, total_cost_usd=0.070103, model_used="fixture")
    tracker.record("another", 1, 2, 3)
    assert tracker.ledger_usage()["model_used"] == "multiple"


@pytest.mark.asyncio
async def test_stale_running_cache_reads_terminal_redis(monkeypatch):
    from app.api import investigation_run_store as store
    monkeypatch.setattr(store, "_MEMORY", {"run": {"status": "running", "_tenant_owner": "a"}})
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
