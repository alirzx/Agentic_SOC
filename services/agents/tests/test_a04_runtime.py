"""Bounded runtime qualification using synthetic inputs only."""

import asyncio
from unittest.mock import AsyncMock

import httpx
import pytest
from app.runtime.contracts import AgentContext
from app.runtime.engine.dispatch import FIXTURE, ExecutionError, evaluation
from app.runtime.engine.settings import RuntimeSettings
from app.runtime.engine.v2 import PROFILES, VERSION, Options
from app.runtime.llm_agents.tool_runner import execute_registry_tool
from app.runtime.tools import CallableSOCTool, SocToolRegistry, ToolContext, ToolPermissionDenied


def tool_context():
    return ToolContext(tenant_id=FIXTURE, incident_id="synthetic", agent_name="triage")


@pytest.mark.asyncio
async def test_contract():
    spy = AsyncMock(return_value={"ok": False})
    registry = SocToolRegistry()
    tool = CallableSOCTool(
        name="lookup",
        description="synthetic",
        fn=spy,
        allowed_agents=frozenset({"triage"}),
        input_schema={"type": "object", "required": ["ref"], "properties": {"ref": {"type": "string"}}, "additionalProperties": False},
        output_schema={"type": "object", "required": ["id"]},
    )
    registry.register(tool)
    with pytest.raises(ValueError, match="duplicate"):
        registry.register(tool)
    ctx = tool_context()
    with pytest.raises(ToolPermissionDenied):
        await registry.execute("lookup", {}, ctx.model_copy(update={"agent_name": "other"}))
    for args in ({}, {"ref": 42}, {"ref": "fixture", "extra": 1}):
        with pytest.raises(ValueError, match="invalid tool input"):
            await registry.execute("lookup", args, ctx)
    spy.assert_not_called()
    with pytest.raises(ValueError, match="invalid tool output"):
        await registry.execute("lookup", {"ref": "fixture"}, ctx)
    spy.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("cancel", [True, False])
async def test_reap(cancel):
    started, stopped = asyncio.Event(), asyncio.Event()

    async def slow():
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            stopped.set()

    tool = CallableSOCTool(name="slow", description="synthetic", fn=slow, timeout_seconds=10 if cancel else 0.02)
    task = asyncio.create_task(tool.execute({}, tool_context()))
    await asyncio.wait_for(started.wait(), 1)
    if cancel:
        task.cancel()
    with pytest.raises(asyncio.CancelledError if cancel else TimeoutError):
        await task
    assert stopped.is_set()


@pytest.mark.asyncio
async def test_shadow_is_not_evidence():
    registry = SocToolRegistry()
    spy = AsyncMock()
    registry.register(CallableSOCTool(name="response.isolate_asset", description="shadow", fn=spy, risk_level="high"))
    ctx = AgentContext(tenant_id=FIXTURE, incident_id="synthetic", objective="review", metadata={"shadow_mode": True})
    result, evidence = await execute_registry_tool(
        registry, ctx, agent_name="investigation", agent_version="2", tool_name="response.isolate_asset", arguments={}, tool_call_count=0
    )
    assert result["simulated"] and evidence is None
    spy.assert_not_called()


def local(monkeypatch, tmp_path):
    key = tmp_path / "key"
    key.write_text("x" * 36)
    for name, value in dict(
        LOCAL_MODEL="qwen3:1.7b", BACKEND="hermes", HERMES_ENABLED="1", OUTPUT_TOKENS="2048", KEY_FILE=str(key)
    ).items():
        monkeypatch.setenv("AISOC_RUNTIME_" + name, value)
    monkeypatch.setenv("AISOC_ENV", "test")


def test_loopback_only(monkeypatch, tmp_path):
    local(monkeypatch, tmp_path)
    assert RuntimeSettings().local_model
    for options in (
        dict(url="http://agent-engine:8097"),
        dict(backend="native"),
        dict(routes={"summary": "native"}),
        dict(output_tokens=2049),
    ):
        with pytest.raises(ValueError):
            RuntimeSettings(**options)
    monkeypatch.setenv("AISOC_ENV", "production")
    with pytest.raises(ValueError):
        RuntimeSettings()


@pytest.mark.asyncio
async def test_fixture_cannot_satisfy_local_request(monkeypatch, tmp_path):
    local(monkeypatch, tmp_path)

    def respond(req):
        assert req.method == "GET" and req.headers["X-SOC-Local-Model"] == "qwen3:1.7b"
        return httpx.Response(
            200,
            json={
                "auth": {"type": "bearer", "required": True},
                "soc_v2": {"version": VERSION, "profiles": sorted(PROFILES), "synthetic": True},
            },
        )

    async with evaluation(FIXTURE, FIXTURE, transport=httpx.MockTransport(respond)) as run:
        with pytest.raises(ExecutionError, match="capability"):
            await run.execute(
                FIXTURE,
                "summary",
                [{"role": "system", "content": "policy"}, {"role": "system", "content": "prompt"}, {"role": "user", "content": "fixture"}],
                Options(),
            )


@pytest.mark.asyncio
async def test_no_synthetic_success(monkeypatch):
    from app.api import copilot
    from app.runtime import adapters

    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("AISOC_ENV", "test")
    ctx = AgentContext(tenant_id=FIXTURE, incident_id="synthetic", objective="review")
    async with evaluation(FIXTURE, FIXTURE):
        with pytest.raises(ExecutionError):
            await copilot._get_openai_reply({}, "fixture", FIXTURE)
        for cls, name in [(adapters.TriageRuntimeAgent, "run_llm_triage"), (adapters.InvestigationRuntimeAgent, "run_llm_investigation")]:
            monkeypatch.setattr(adapters, name, AsyncMock(side_effect=ExecutionError("unavailable")))
            with pytest.raises(ExecutionError, match="unavailable"):
                await cls(SocToolRegistry()).execute(ctx)
