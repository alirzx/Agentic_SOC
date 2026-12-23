"""No database, real connectors, credentials or provider. Optional authenticated loopback."""

import json
import os
import re
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import pytest
from app.agents.auto_triage_agent import run_auto_triage
from app.agents.cloud_agent import run_cloud
from app.agents.identity_agent import run_identity
from app.agents.insider_threat_agent import run_insider_threat
from app.agents.phishing_agent import run_phishing
from app.api import contextual, copilot
from app.integrations.tkg import recon, tools
from app.investigator import orchestrator, recon_agent, siem_agent
from app.investigator.state import InvestigatorState
from app.llm import safe_ainvoke
from app.llm.factory import make_chat_model
from app.llm.prompt_registry import default_registry
from app.models.state import InvestigationState
from app.privacy.context import privacy_context
from app.runtime.contracts import AgentContext
from app.runtime.engine.dispatch import FIXTURE, ExecutionError, evaluation
from app.runtime.engine.v2 import Identity, Result, Usage
from app.runtime.llm_agents.execution_errors import InvestigationExecutionMeta
from app.runtime.llm_agents.investigation import run_llm_investigation
from app.runtime.llm_agents.structured_step import invoke_investigation_step
from app.runtime.llm_agents.triage import run_llm_triage
from app.runtime.tools import CallableSOCTool, SocToolRegistry
from langchain_core.messages import HumanMessage, SystemMessage


def result(req, text):
    return Result(
        **{k: getattr(req, k) for k in Identity.model_fields},
        state="completed",
        text=text,
        usage=Usage(attempts=1, input_tokens=10, output_tokens=2, tool_calls=0, auxiliary_calls=0),
    )


async def native(req):
    assert "endpoint01.corp.synthetic.test" not in req.model_dump_json()
    content = req.messages[-1].content
    if req.profile == "investigation" and "A03 registry" in content:
        evidence = re.search(r"evidence_id=([0-9a-f-]{36}):", content)
        if not evidence:
            return result(req, json.dumps({"action": "tool", "tool": "test.lookup_fixture", "arguments": {"evidence_id": "fixture-1"}}))
        claim = {"claim": "Fixture observed", "confidence": 0.7, "evidence_ids": [evidence[1]]}
        return result(req, json.dumps({"action": "conclude", "output": {"status": "completed", "claims": [claim]}}))
    if "A03 history" in content:
        assert "10.8.9.10" not in content and "analyst-fixture-17" not in content
        if req.profile == "planner":
            peer = str(UUID(int=8)) in content
            entity = str(UUID(int=8 if peer else 7))
            assert entity in content
            return result(
                req,
                json.dumps({"action": "call_tool", "tool": "get_timeline" if peer else "get_neighbors", "arguments": {"entity": entity}}),
            )
        assert "2025-01-02T03:04:05" in content
        claims = [{"claim": "Observed", "citations": [f"{UUID(int=3)}/{UUID(int=9)}"]}, {"claim": "Invented", "citations": ["invalid"]}]
        return result(req, json.dumps({"summary": "Synthetic history", "historical_claims": claims}))
    outputs = {
        "siem": '{"summary":"Synthetic plan","searches":[{"query":"index=fixture host=synthetic"}]}',
        "planner": '{"action":"insufficient_evidence"}',
        "report": "# Synthetic report",
        "persian": "# گزارش رخداد آزمایشی",
        "registry": '{"classification":"synthetic","confidence":0.55}',
        "investigation": '{"action":"conclude","output":{}}',
        "copilot": "Synthetic copilot",
        "contextual": "Synthetic contextual",
        "summary": "Synthetic summary",
    }
    if req.profile in ("auto", "specialist", "identity", "cloud", "phishing", "insider"):
        return result(req, '{"verdict":"true_positive","confidence":0.55,"rationale":"Synthetic fixture only."}')
    return result(req, outputs.get(req.profile, '{"summary":"Synthetic assessment","confidence":0.55,"searches":[]}'))


@pytest.fixture(
    params=[
        "native",
        pytest.param("hermes", marks=pytest.mark.skipif("SOC_ENGINE_KEY_FILE" not in os.environ, reason="loopback not provisioned")),
    ]
)
def backend(request, monkeypatch, privacy_enabled):
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic")
    monkeypatch.setenv("AISOC_RUNTIME_BACKEND", request.param)
    if request.param == "hermes":
        monkeypatch.setenv("AISOC_RUNTIME_HERMES_ENABLED", "true")
        monkeypatch.setenv("AISOC_RUNTIME_KEY_FILE", os.environ["SOC_ENGINE_KEY_FILE"])
    return evaluation(FIXTURE, FIXTURE, native=native)


def completed(run):
    assert all(e.state in {"started", "completed"} for e in run.events)
    return [e.identity.profile for e in run.events if e.state == "completed"]


@pytest.mark.asyncio
@pytest.mark.parametrize("available", [False, True])
async def test_graph(backend, monkeypatch, available):
    from app.integrations.splunk import inventory

    monkeypatch.setattr(inventory, "load_inventory", AsyncMock(return_value=None))
    monkeypatch.setattr(siem_agent, "_execute_search", AsyncMock(return_value={"status": "SUCCESS_NO_RESULTS" if available else "unavailable"}))
    monkeypatch.setattr(recon_agent, "match_threatintel_iocs", AsyncMock(return_value={}))
    monkeypatch.setattr(recon_agent, "enrich_ioc", AsyncMock(return_value={}))
    monkeypatch.setattr(orchestrator, "_publish_stage", AsyncMock())
    monkeypatch.setattr(orchestrator, "_activity", AsyncMock())
    monkeypatch.setattr(orchestrator, "_GRAPH", None)
    state = InvestigatorState(case_id="synthetic", tenant_id=FIXTURE, alert_summary="Synthetic sign in")
    with privacy_context(FIXTURE):
        async with backend as run:
            final = await orchestrator._build_graph().ainvoke(state.to_dict())
            success = available
            siem_agent._execute_search.assert_awaited_once()
            assert siem_agent._execute_search.await_args.kwargs["query"] == "index=fixture host=synthetic"
            assert final["status"] == ("completed" if success else "failed")
            assert final["error"] == (None if success else "incomplete_evidence")
            assert "Synthetic report" in final["report_md"]
            assert "گزارش رخداد آزمایشی" in final["report_md_fa"]
            assert final["forensic"]["summary"] == "Synthetic assessment"
            assert completed(run) == ["assessment", "siem", "forensic", "advisory", "report", "persian"]


@pytest.mark.asyncio
async def test_agents(backend):
    with privacy_context(FIXTURE):
        async with backend as run:
            prompt = default_registry().get("summary.system")
            answer = await safe_ainvoke(
                make_chat_model("summary", workload="summary", max_tokens=512),
                [SystemMessage(content=prompt.text), HumanMessage(content="host=endpoint01.corp.synthetic.test")],
            )
            assert answer.content == "Synthetic summary"
            for agent in (run_auto_triage, run_identity, run_cloud, run_phishing, run_insider_threat):
                state = InvestigationState(incident_id=uuid4(), tenant_id=UUID(FIXTURE), alert_summary="Synthetic login")
                updated = await agent(state)
                assert updated.confidence == 0.55
            triage = await run_llm_triage(
                AgentContext(tenant_id=FIXTURE, incident_id="fixture", objective="Review login"), SocToolRegistry()
            )
            assert triage.confidence == 0.55
            assert completed(run) == ["summary", "auto", "identity", "cloud", "phishing", "insider", "registry"]


@pytest.mark.asyncio
async def test_recon(backend):
    state = InvestigatorState(case_id="synthetic", tenant_id=FIXTURE, alert_summary="Synthetic")
    limits = tools.Limits(unknown_input_usd_per_1k=0.0001, unknown_output_usd_per_1k=0.0001)
    session = tools.Session(None, None, UUID(FIXTURE), "fixture", "synthetic", [], limits)
    fact = {"fact_id": str(uuid4()), "valid_from": "2025-01-02T03:04:05+00:00", "recorded_at": "2025-02-02T03:04:05+00:00"}
    session.evidence.append({"tool": "tkg.get_timeline", "status": "complete", "data": {"facts": [fact]}})
    view = recon.prompt_evidence(session.evidence)[0]["facts"][0]
    assert all(view[k] == v for k, v in fact.items())
    token = tools.active.set(session)
    try:
        with privacy_context(FIXTURE):
            async with backend as run:
                step = recon.parse_planner_step(await recon.choose(state, session))
                assert step.action == "insufficient_evidence"
                final = await recon_agent._llm_recon(state)
                assert final["_assessment_outcome"] == "validated_output"
                assert session.model_budget.provider_calls == session.model_budget.reported_calls == 2
                assert session.model_budget.reported_tokens == 24
                assert completed(run) == ["planner", "assessment"]
                session.workspace = uuid4()
                with pytest.raises(ExecutionError, match="workspace"):
                    await recon.choose(state, session)
                assert run.attempts == 2
                assert session.model_budget.provider_calls == 2
    finally:
        tools.active.reset(token)


@pytest.mark.asyncio
async def test_conversation(backend):
    with privacy_context(FIXTURE):
        async with backend as run:
            history = {"messages": [{"role": "user", "content": "first"}, {"role": "assistant", "content": "second"}]}
            assert await copilot._get_openai_reply(history, "third", FIXTURE) == "Synthetic copilot"
            assert await contextual._call_llm("Summarize", "fixture", "unused") == ("Synthetic contextual", 12)
            assert completed(run) == ["copilot", "contextual"]


@pytest.mark.asyncio
async def test_repair(privacy_enabled, monkeypatch):
    monkeypatch.setenv("AISOC_RUNTIME_RETRIES", "1")
    attempts = []

    async def provider(req):
        attempts.append(req)
        return result(req, "bad") if len(attempts) == 1 else await native(req)

    with privacy_context(FIXTURE):
        async with evaluation(FIXTURE, FIXTURE, native=provider) as run:
            meta = InvestigationExecutionMeta()
            step = await invoke_investigation_step(
                make_chat_model("investigation", workload="investigation", max_tokens=1024),
                nonce="test",
                user_content="fixture",
                attempt_index=1,
                exec_meta=meta,
            )
            assert step.action == "conclude" and meta.llm_calls == 2
            assert run.repairs == 1 and attempts[0].turn_id == attempts[1].turn_id
            assert attempts[0].attempt_id != attempts[1].attempt_id


def investigation_context():
    return AgentContext(tenant_id=FIXTURE, incident_id="fixture", objective="A03 registry", metadata={"siem_catalogue": ""})


def registry_for(fn):
    registry = SocToolRegistry()
    registry.register(
        CallableSOCTool(name="test.lookup_fixture", description="Read one fixture", allowed_agents=frozenset({"investigation"}), fn=fn)
    )
    return registry


@pytest.mark.asyncio
async def test_registry_loop(backend, monkeypatch):
    monkeypatch.setenv("AGENTIC_MAX_TOOL_CALLS", "1")
    with privacy_context(FIXTURE):
        async with backend as run:
            registry = registry_for(lambda **args: run.lookup(run.id, "test.lookup_fixture", args).model_dump(mode="json"))
            output = await run_llm_investigation(investigation_context(), registry)
            assert completed(run) == ["investigation"] * 2
            assert output.status == "success" and run.tools == len(output.evidence) == 1
            assert output.findings[0].evidence_ids == [output.evidence[0].id]


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["unknown", "unavailable", "error", "budget", "malformed"])
async def test_registry_denial(privacy_enabled, monkeypatch, failure):
    from app.runtime.llm_agents.execution_errors import InvestigationStructuredOutputError

    monkeypatch.setenv("AGENTIC_MAX_LLM_CALLS", "1" if failure == "budget" else "2")
    monkeypatch.setenv("AISOC_RUNTIME_RETRIES", "1")
    calls = []

    async def provider(req):
        calls.append(req)
        if failure == "malformed":
            return result(req, "bad")
        if len(calls) == 1:
            return await native(req)
        claim = {"claim": "Invented", "confidence": 0.9, "evidence_ids": [str(uuid4())]}
        return result(req, json.dumps({"action": "conclude", "output": {"status": "completed", "claims": [claim]}}))

    registry = (
        SocToolRegistry()
        if failure == "unknown"
        else registry_for(lambda **args: {"error": "denied"} if failure == "error" else {"status": "unavailable"})
    )
    with privacy_context(FIXTURE):
        async with evaluation(FIXTURE, FIXTURE, native=provider) as run:
            if failure == "malformed":
                with pytest.raises(InvestigationStructuredOutputError):
                    await run_llm_investigation(investigation_context(), registry)
                assert run.attempts == 2 and run.repairs == 1
                return
            output = await run_llm_investigation(investigation_context(), registry)
            assert output.status == "failed" and not output.evidence
            assert all(f.statement != "Invented" for f in output.findings)
            assert run.attempts == (1 if failure == "budget" else 2)


@pytest.mark.asyncio
async def test_history_runtime(backend, monkeypatch, tmp_path):
    import httpx
    from app.integrations.tkg.binding import Binding
    from app.runtime.catalog import build_tool_registry

    from tests.test_tkg_workspace_recon import Live, historical_peer, uid

    b = Binding(uid(2), UUID(FIXTURE), "fixture", uid(3), uid(4), "blue", "splunk", "index-a", uid(5))
    monkeypatch.setenv("AISOC_TKG_ORIGIN_FIXTURE", "https://fixture.invalid")
    monkeypatch.setenv("AISOC_TKG_SECRET_DIR", str(tmp_path))
    monkeypatch.setenv("AISOC_LLM_PRIVACY_REQUIRED", "1")
    path = tmp_path / "reader" / FIXTURE / str(b.id)
    path.parent.mkdir(parents=True)
    path.write_text("fixture-pat")

    class Scope(Live):
        async def fetchval(self, query, workspace, binding):
            return (workspace, binding) == (b.tenant_id, b.id)

    events = []
    serve = historical_peer(b, events, "endpoint01.corp.synthetic.test")
    async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as client:
        limits = tools.Limits(
            loop_enabled=True,
            max_iterations=2,
            max_llm_calls=3,
            max_results=3,
            unknown_input_usd_per_1k=0.0001,
            unknown_output_usd_per_1k=0.0001,
        )
        session = tools.Session(Scope(), client, b.tenant_id, uid(6), b.connector_id, [b], limits)
        state = InvestigatorState(tenant_id=FIXTURE, case_id="synthetic", alert_summary="A03 history 10.8.9.10 user=analyst-fixture-17")
        with privacy_context(FIXTURE):
            async with backend as run:
                output = await recon.reason(state, session, build_tool_registry(), recon_agent._llm_recon)
                assert completed(run) == ["planner", "planner", "assessment"]
    assert events == ["resolve", "context", "search", "initialize", "tools/list", "neighbors", "timeline"]
    history = state.recon.history
    assert history["provider_calls"] == history["reported_calls"] == 3
    assert history["assessment_status"] == "validated_output"
    assert history["tool_calls"] == 5 and history["tool_requests"] == 7
    assert history["evidence"][-1]["data"]["truncated"]
    claims = recon.validate_historical_claims(output["historical_claims"], history)
    assert [c["claim"] for c in claims] == ["Observed"]
    assert claims[0]["citations"] == [f"{b.kb_id}/{uid(9)}"]


@pytest.mark.asyncio
async def test_explain(backend):
    from app.api.explain import _llm_summary
    from app.security.llm_resolver import LlmConfig

    cfg = LlmConfig(True, "https://fixture.invalid", "synthetic", "synthetic", "environment", "")
    with privacy_context(FIXTURE):
        async with backend as run:
            assert await _llm_summary({"title": "Synthetic login"}, [], "fallback", cfg) == "Synthetic summary"
            assert completed(run) == ["summary"]


@pytest.mark.asyncio
async def test_drafting_error_log_denies_sensitive_detail(privacy_enabled, caplog):
    from app.playbook import nl_drafter

    async def provider(req):
        raise RuntimeError("sensitive-canary")

    with privacy_context(FIXTURE):
        async with evaluation(FIXTURE, FIXTURE, native=provider) as run:
            assert await nl_drafter._llm_draft("Draft a review") is None
            assert run.attempts == 1 and run.uncertain
            assert "sensitive-canary" not in caplog.text
