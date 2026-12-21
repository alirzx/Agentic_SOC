"""Run under env -i with the agents package and a disposable loopback listener."""

import asyncio
import json
import os
import secrets
import sys
from unittest.mock import AsyncMock, patch
from uuid import UUID, uuid4


def restrict(event, args):
    if event == "socket.connect" and args[1] != ("127.0.0.1", 8097):
        raise PermissionError("only the qualification engine is available")
    if event in {"socket.sendto", "subprocess.Popen", "os.system"}:
        raise PermissionError("offline dependencies")


async def main():
    if os.environ.get("AISOC_ENV") != "test" or os.environ.get("AISOC_RUNTIME_LOCAL_MODEL") != "qwen3:1.7b":
        raise SystemExit("explicit local test configuration required")
    sys.addaudithook(restrict)
    os.environ.update(
        OPENAI_API_KEY="synthetic",
        OPENAI_BASE_URL="http://127.0.0.1:1/v1",
        AGENTIC_MAX_TOOL_CALLS="1",
        AGENTIC_MAX_LLM_CALLS="3",
        AISOC_LLM_PRIVACY_ENABLED="1",
        AISOC_PRIVACY_TOKEN_KEY=secrets.token_hex(32),
        AISOC_RUNTIME_HERMES_ENABLED="true",
        AISOC_RUNTIME_BACKEND="hermes",
        AISOC_RUNTIME_OUTPUT_TOKENS="2048",
        AISOC_INVESTIGATION_REPORT_OUTPUT_TOKENS="2048",
        AISOC_SKIP_EMBEDDINGS="1",
    )
    from app.agents.auto_triage_agent import run_auto_triage
    from app.agents.cloud_agent import run_cloud
    from app.agents.identity_agent import run_identity
    from app.agents.insider_threat_agent import run_insider_threat
    from app.agents.phishing_agent import run_phishing
    from app.api import contextual, copilot
    from app.integrations.splunk import inventory
    from app.integrations.splunk.soc_tool import SplunkSearchSocTool
    from app.integrations.tkg import recon
    from app.integrations.tkg import tools as tkg
    from app.investigator import orchestrator, persian_report, recon_agent, siem_agent
    from app.investigator.state import InvestigatorState
    from app.models.state import InvestigationState
    from app.privacy.context import privacy_context
    from app.runtime.adapters import InvestigationRuntimeAgent
    from app.runtime.catalog import build_agent_registry
    from app.runtime.contracts import AgentContext
    from app.runtime.engine.dispatch import FIXTURE, evaluation
    from app.runtime.engine.settings import startup_check
    from app.runtime.tools import CallableSOCTool, SocToolRegistry

    startup_check()
    registry = build_agent_registry()
    summary = "Synthetic sign-in from 192.0.2.4. No corroborating evidence available."
    incident = str(uuid4())
    tasks = dict(auto=run_auto_triage, identity=run_identity, cloud=run_cloud, phishing=run_phishing, insider=run_insider_threat)

    async def exercise(name):
        if name in tasks:
            state = InvestigationState(incident_id=UUID(incident), tenant_id=UUID(FIXTURE), alert_summary=summary)
            result = await tasks[name](state)
            if name == "auto" and os.getenv("A04_EXPORT_AUTO") == "1":
                event = run.events[-1]
                if event.state != "completed" or not result.verdict or not event.usage or len(run.events) != 2:
                    raise RuntimeError("unverified result")
                record = dict(
                    run_id=str(run.id),
                    alert_id=incident,
                    verdict=result.verdict,
                    confidence=result.confidence,
                    rationale=" ".join(result.confidence_basis),
                    tokens=event.usage.input_tokens + event.usage.output_tokens,
                    model_version=run.settings.local_model,
                )
                with open("auto.json", "x", encoding="utf-8", opener=lambda path, flags: os.open(path, flags, 0o600)) as output:
                    json.dump(record, output)
            return dict(verdict=bool(result.verdict), confidence=result.confidence)
        if name == "planner":
            limits = tkg.Limits(unknown_input_usd_per_1k=0.0001, unknown_output_usd_per_1k=0.0001)
            session = tkg.Session(None, None, UUID(FIXTURE), "fixture", incident, [], limits)
            state = InvestigatorState(case_id=incident, tenant_id=FIXTURE, alert_summary=summary)
            token = tkg.active.set(session)
            try:
                step = recon.parse_planner_step(await recon.choose(state, session))
                return dict(action=step.action, calls=session.model_budget.reported_calls)
            finally:
                tkg.active.reset(token)
        if name == "persian":
            with patch.object(persian_report, "_fallback_persian", wraps=persian_report._fallback_persian) as fallback:
                text = await persian_report.write_persian_soc_report(case_id=incident, english_md=summary, context="Synthetic")
                return dict(text=bool(text), fallback=fallback.called)
        if name == "copilot":
            return dict(
                text=bool(
                    await copilot._get_openai_reply({"messages": []}, "In one short sentence, summarize this synthetic sign-in.", FIXTURE)
                )
            )
        if name == "contextual":
            answer, usage = await contextual._call_llm("Summarize", summary, "unused")
            return dict(text=bool(answer), tokens=usage)
        if name == "graph":
            state = InvestigatorState(case_id=incident, tenant_id=FIXTURE, alert_summary=summary)
            with (
                patch.object(inventory, "load_inventory", AsyncMock(return_value=None)),
                patch.object(siem_agent, "_execute_search", AsyncMock(return_value={"status": "unavailable"})),
                patch.object(recon_agent, "match_threatintel_iocs", AsyncMock(return_value={})),
                patch.object(recon_agent, "enrich_ioc", AsyncMock(return_value={})),
                patch.object(orchestrator, "_publish_stage", AsyncMock()),
                patch.object(orchestrator, "_activity", AsyncMock()),
            ):
                final = await orchestrator._build_graph().ainvoke(state.to_dict())
            return dict(status=final["status"], report=bool(final.get("report_md")), persian=bool(final.get("report_md_fa")))
        context = AgentContext(tenant_id=FIXTURE, incident_id=incident, objective=summary)
        if name == "simulated_read":
            # No client, no query evaluation, no network, no evidentiary hit.
            registry_tools = SocToolRegistry()

            async def no_hits(**args):
                if not args.get("query") or len(args["query"]) > 512:
                    raise ValueError("invalid read")
                run.lookup(run.id, "test.lookup_fixture", {"evidence_id": "fixture-1"})
                return {"status": "SUCCESS_NO_RESULTS", "event_count": 0, "events": [], "simulated": True}

            registry_tools.register(
                CallableSOCTool(
                    name="splunk_search",
                    description="Synthetic read only",
                    allowed_agents=frozenset({"investigation"}),
                    input_schema={**SplunkSearchSocTool.input_schema, "additionalProperties": False},
                    fn=no_hits,
                )
            )
            context.metadata["siem_catalogue"] = "Synthetic authentication events in index=fixture. Field user."
            context.objective = "Check historical authentication activity for fixture-user in the last 15 minutes. Report gaps."
            result = await InvestigationRuntimeAgent(registry_tools).execute(context)
            return dict(
                status=result.status,
                mode=context.metadata.get("execution_mode"),
                evidence=len(result.evidence),
                requests=len(context.metadata.get("investigation_state", {}).get("tool_calls", [])),
            )
        agent = registry.get(name)
        if name == "investigation":
            tools = SocToolRegistry()
            tools.register(
                CallableSOCTool(
                    name="test.lookup_fixture",
                    description="Observe synthetic login fixture-1",
                    input_schema={
                        "type": "object",
                        "properties": {"evidence_id": {"const": "fixture-1"}},
                        "required": ["evidence_id"],
                        "additionalProperties": False,
                    },
                    fn=lambda **args: run.lookup(run.id, "test.lookup_fixture", args).model_dump(mode="json"),
                )
            )
            agent = InvestigationRuntimeAgent(tools)
            context.metadata["siem_catalogue"] = ""
            context.objective = "Verify the sign-in. First call test.lookup_fixture with evidence_id fixture-1. Then conclude using only the observed evidence."
        result = await agent.execute(context)
        return dict(status=result.status, mode=context.metadata.get("execution_mode"), evidence=len(result.evidence))

    for name in sys.argv[1:] or [
        "triage",
        *tasks,
        "investigation",
        "copilot",
        "contextual",
        "graph",
        "threat-intel",
        "correlation",
        "validation",
        "decision",
        "report",
        "response",
    ]:
        with privacy_context(FIXTURE):
            async with evaluation(FIXTURE, FIXTURE) as run:
                try:
                    outcome = await exercise(name)
                except Exception as exc:  # noqa: BLE001
                    outcome = {"error": type(exc).__name__}
                events = [(e.identity.profile, e.state, str(e.identity.attempt_id)) for e in run.events if e.state != "started"]
                print(json.dumps(dict(case=name, run_id=str(run.id), outcome=outcome, events=events, tools=run.tools)), flush=True)


if __name__ == "__main__":
    asyncio.run(main())
