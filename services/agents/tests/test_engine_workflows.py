"""No database, real connectors, credentials or provider. Optional authenticated loopback."""

import os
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
from app.runtime.llm_agents.structured_step import invoke_investigation_step
from app.runtime.llm_agents.triage import run_llm_triage
from app.runtime.tools import SocToolRegistry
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
    outputs = {
        "planner": '{"action":"insufficient_evidence"}',
        "report": "# Synthetic report",
        "persian": "# گزارش رخداد آزمایشی",
        "registry": '{"classification":"synthetic","confidence":0.55}',
        "investigation": '{"action":"conclude","output":{}}',
        "copilot": "Synthetic copilot",
        "contextual": "Synthetic contextual",
        "summary": "Synthetic summary",
    }
    if req.profile in ("auto", "specialist"):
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
async def test_graph(backend, monkeypatch):
    from app.integrations.splunk import inventory

    monkeypatch.setattr(inventory, "load_inventory", AsyncMock(return_value=None))
    monkeypatch.setattr(siem_agent, "_execute_search", AsyncMock(return_value={"status": "unavailable"}))
    monkeypatch.setattr(recon_agent, "match_threatintel_iocs", AsyncMock(return_value={}))
    monkeypatch.setattr(recon_agent, "enrich_ioc", AsyncMock(return_value={}))
    monkeypatch.setattr(orchestrator, "_publish_stage", AsyncMock())
    monkeypatch.setattr(orchestrator, "_activity", AsyncMock())
    monkeypatch.setattr(orchestrator, "_GRAPH", None)
    state = InvestigatorState(case_id="synthetic", tenant_id=FIXTURE, alert_summary="Synthetic sign in")
    with privacy_context(FIXTURE):
        async with backend as run:
            final = await orchestrator._build_graph().ainvoke(state.to_dict())
            assert final["status"] == "completed"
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
            assert completed(run) == ["summary", "auto", *(["specialist"] * 4), "registry"]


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
