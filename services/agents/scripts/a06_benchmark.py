"""Opt-in synthetic prompt probes. No automatic retries or connector access."""

import argparse
import asyncio
import json
import os
import sqlite3
import time
from pathlib import Path

CAPS = dict(smoke=3000, triage=8000, specialists=16000, recon=24000, native=32000, hermes=32000, reports=15000, regression=20000)
GROUPS = dict(
    smoke="smoke",
    summary="triage",
    auto="triage",
    identity="specialists",
    cloud="specialists",
    phishing="specialists",
    insider="specialists",
    planner="recon",
    assessment="recon",
    report="reports",
    persian="reports",
    copilot="reports",
)
URL = "https://freemodel.in/v1"
MODEL = "deepseek-v4.1-flash-1017"


def check(env):
    required = dict(
        AISOC_ENV="test",
        A06_TEST_LIVE_LLM="1",
        A06_TEST_LLM_MODEL=MODEL,
        A06_TEST_LLM_BASE_URL=URL,
        AISOC_LLM_PRIVACY_REQUIRED="1",
        AISOC_LLM_PRIVACY_ENABLED="1",
        AISOC_PRIVACY_BACKEND="remote",
        AISOC_AGENTS_LLM_CONTRACT_ENFORCED="1",
        AISOC_LLM_RESPONSE_CACHE="0",
    )
    if any(env.get(k) != v for k, v in required.items()) or not env.get("FREEMODEL_IN_API_KEY", "").strip():
        raise ValueError("configuration")
    quota = int(env.get("A06_TEST_AVAILABLE_TOKENS", "0"))
    if quota <= 0:
        raise ValueError("quota")
    return min(quota, sum(CAPS.values()))


def reserve(db, category, amount, quota):
    # A committed pending row blocks other workers even after process death.
    with db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS calls(category TEXT, reserved INTEGER, actual INTEGER)")
        if db.execute("SELECT 1 FROM calls WHERE actual IS NULL").fetchone():
            raise RuntimeError("unresolved")
        total, group = db.execute("SELECT sum(actual),sum(CASE WHEN category=? THEN actual ELSE 0 END) FROM calls", (category,)).fetchone()
        if amount <= 0 or (total or 0) + amount > quota or (group or 0) + amount > CAPS[category]:
            raise RuntimeError("budget")
        return db.execute("INSERT INTO calls VALUES (?,?,NULL)", (category, amount)).lastrowid


def prompt(name):
    from app.llm.prompt_registry import default_registry

    if name == "smoke":
        return 'Return only the JSON object {"ok":true}.'
    if name == "summary":
        return default_registry().get("summary.system").text
    if name in ("planner", "assessment"):
        keys = ("system", "planner", "evidence_policy") if name == "planner" else ("final_assessment",)
        return "\n".join(default_registry().get("recon." + k).text for k in keys)
    if name == "copilot":
        from app.api.copilot import _system_prompt

        return _system_prompt(None)
    if name == "report":
        from app.investigator.report_writer_agent import _SYSTEM_PROMPT

        return _SYSTEM_PROMPT.format(case_id="synthetic")
    if name == "persian":
        from app.investigator.persian_report import _PERSIAN_SYSTEM_PROMPT

        return _PERSIAN_SYSTEM_PROMPT.format(case_id="synthetic")
    from app.agents import auto_triage_agent, cloud_agent, identity_agent, insider_threat_agent, phishing_agent

    return dict(auto=auto_triage_agent, identity=identity_agent, insider=insider_threat_agent, phishing=phishing_agent, cloud=cloud_agent)[
        name
    ]._SYSTEM_PROMPT


class Meter:
    def __init__(self, db, category, quota):
        self.db, self.category, self.quota = db, category, quota
        self.calls = []

    async def before(self, request):
        if request.method != "POST" or str(request.url) != URL + "/chat/completions":
            raise ValueError("destination")
        body = json.loads(request.content)
        output = body.get("max_completion_tokens", body.get("max_tokens"))
        if body["model"] != MODEL or not 0 < output <= 768 or body.get("stream"):
            raise ValueError("request")
        self.bound = 256 + len(request.content) + output
        self.row = reserve(self.db, self.category, self.bound, self.quota)
        self.start = time.monotonic()

    async def after(self, response):
        response.raise_for_status()
        await response.aread()
        usage = response.json()["usage"]
        inputs, outputs = usage["prompt_tokens"], usage["completion_tokens"]
        if (
            not all(type(n) is int and n > 0 for n in (inputs, outputs))
            or usage.get("total_tokens", inputs + outputs) != inputs + outputs
            or inputs + outputs > self.bound
        ):
            raise RuntimeError("usage")
        with self.db:
            self.db.execute("UPDATE calls SET actual=? WHERE rowid=? AND actual IS NULL", (inputs + outputs, self.row))
        self.calls.append(dict(inputs=inputs, outputs=outputs, elapsed_ms=round(1000 * (time.monotonic() - self.start))))


async def investigation(tenant):
    from contextlib import ExitStack
    from unittest.mock import AsyncMock, patch
    from app.integrations.splunk import inventory
    from app.investigator import orchestrator, recon_agent, siem_agent
    from app.investigator.state import InvestigatorState

    with ExitStack() as stack:
        for module, attribute, value in (
            (inventory, "load_inventory", None),
            (siem_agent, "_execute_search", {"status": "SUCCESS_NO_RESULTS"}),
            (recon_agent, "match_threatintel_iocs", {}),
            (recon_agent, "enrich_ioc", {}),
            (orchestrator, "_publish_stage", None),
            (orchestrator, "_activity", None),
        ):
            stack.enter_context(patch.object(module, attribute, AsyncMock(return_value=value)))
        state = InvestigatorState(case_id="synthetic", tenant_id=tenant, alert_summary="Synthetic sign in")
        result = await orchestrator._build_graph().ainvoke(state.to_dict())
        return result["status"] == "completed" and bool(result.get("report_md") and result.get("report_md_fa"))


async def run(name, backend, quota, db):
    from unittest.mock import patch
    import httpx
    from langchain_core.messages import HumanMessage, SystemMessage
    from app.llm import factory, safe_ainvoke
    from app.privacy.context import async_privacy_context
    from app.runtime.engine.dispatch import FIXTURE
    from app.runtime.engine.v2 import PROFILES

    full = name == "investigation"
    meter = Meter(db, backend if full else GROUPS[name], quota)
    chat_type = factory.ChatOpenAI
    original = factory.make_chat_model
    profiles = []

    def bounded(**params):
        params.update(
            max_tokens=min(params.get("max_tokens") or 768, 768), max_retries=0, temperature=0, timeout=60, http_async_client=client
        )
        return chat_type(**params)

    def routed(*args, **kwargs):
        chat = original(*args, **kwargs)
        if bool(getattr(chat, "_soc_workspace", None)) != (backend == "hermes"):
            raise ValueError("route")
        profiles.append(kwargs["workload"])
        return chat

    async with (
        async_privacy_context(FIXTURE) as session,
        httpx.AsyncClient(
            follow_redirects=False, trust_env=False, event_hooks={"request": [meter.before], "response": [meter.after]}
        ) as client,
    ):
        if not session or not session.gateway.is_remote:
            raise ValueError("privacy")
        with (
            factory.llm_override(model=MODEL, base_url=URL, api_key=os.environ["FREEMODEL_IN_API_KEY"]),
            patch.object(factory, "ChatOpenAI", bounded),
        ):
            if full:
                # The graph modules import the factory by value. Check each
                # instantiated profile at the provider boundary as well.
                from app.investigator import forensic_agent, persian_report, recon_agent, report_writer_agent, responder_agent, siem_agent
                from contextlib import ExitStack

                with ExitStack() as stack:
                    for module in (forensic_agent, persian_report, recon_agent, report_writer_agent, responder_agent, siem_agent):
                        if hasattr(module, "make_chat_model"):
                            stack.enter_context(patch.object(module, "make_chat_model", routed))
                    stack.enter_context(patch.object(factory, "make_chat_model", routed))
                    valid = await investigation(FIXTURE)
                    valid = valid and set(profiles) == {"assessment", "siem", "forensic", "advisory", "report", "persian"}
            else:
                profile = "summary" if name == "smoke" else name
                policy = PROFILES[profile]
                output = 64 if name == "smoke" else min(policy.output, 768)
                messages = [
                    SystemMessage(content=prompt(name)),
                    HumanMessage(content="Synthetic failed login on endpoint01.corp.synthetic.test. No other evidence."),
                ]
                chat = routed(policy.role, workload=profile, max_tokens=output, max_retries=0, timeout=60)
                result = await safe_ainvoke(chat, messages)
                valid = json.loads(result.content) == {"ok": True} if name == "smoke" else bool(result.content.strip())
            valid = valid and len(profiles) == len(meter.calls)
            print(json.dumps(dict(probe=name, backend=backend, model=MODEL, profiles=profiles, calls=meter.calls, valid=valid)))
            if not valid:
                raise ValueError("output")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--probe", choices=[*GROUPS, "investigation"], default="smoke")
    parser.add_argument("--backend", choices=("native", "hermes"), default="native")
    parser.add_argument("--live", action="store_true")
    args = parser.parse_args()
    if not args.live:
        print(json.dumps(dict(live=False, caps=CAPS, probes=[*GROUPS, "investigation"])))
    else:
        try:
            limit = check(os.environ)
            os.umask(0o077)
            ledger = sqlite3.connect(Path.home() / ".a06-usage.sqlite3")
            task = run(args.probe, args.backend, limit, ledger)
            asyncio.run(asyncio.wait_for(task, 420 if args.probe == "investigation" else 60))
        except Exception as exc:
            raise SystemExit("Benchmark stopped: " + type(exc).__name__) from None
