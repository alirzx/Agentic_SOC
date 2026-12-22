"""
ResponderAgent — Phase 3 of the investigator pipeline.

Responsibilities:
  • Generate a prioritised response plan (containment → eradication → recovery)
  • Estimate effort and risk
  • All actions are DRY-RUN only — no live execution occurs here
"""

from __future__ import annotations

import time
from typing import Any

import structlog
from langchain_core.messages import HumanMessage, SystemMessage

from app.core.cost_telemetry import last_llm_call_record
from app.core.investigation_settings import investigation_settings
from app.llm import safe_ainvoke
from app.llm.factory import make_chat_model, resolve_model_alias
from app.prompt_serialization import summarize_structure_for_llm

from .bundle_prompt import format_bundle_prompt_append
from .explanation_prompt import format_explanation_guidance
from .prompt_sanitizer import (
    sanitize_iterable_of_strings,
    sanitize_text,
)
from .structured import assessment
from .state import InvestigatorState, ResponderPlan, StepKind
from .tools import sha256_of

logger = structlog.get_logger()

_SYSTEM_PROMPT = """You are the ResponderAgent of an AI Security Operations Centre.
Based on the forensic findings, generate a concrete incident response plan.
All actions are DRY-RUN / Recommended only — do NOT perform any real actions.

Rules:
- Scope containment to hosts/users present in evidence. If none identified, first
  action must be identify the originating endpoint/user — do not isolate "all Windows".
- Do NOT recommend blocking legitimate Windows binaries (fodhelper.exe, sdclt.exe,
  computerdefaults.exe, eventvwr.exe). Prefer detecting anomalous parent/child or
  registry+process correlation.
- Credential rotation / reimage only when compromise or credential theft is evidenced.
- Risk level reflects investigation priority when impact is unconfirmed; say so in summary.
- Prefix each step with status "Recommended:" so reports never imply execution.

Respond ONLY with a JSON object:
{
  "recommended_actions": [
    {"priority": 1, "action": "...", "rationale": "...", "risk": "low|medium|high"}
  ],
  "containment_steps": ["Recommended: ..."],
  "eradication_steps": ["Recommended: ..."],
  "recovery_steps": ["Recommended: ..."],
  "estimated_effort_hours": 4.0,
  "risk_level": "low|medium|high|critical",
  "summary": "Two-sentence response summary."
}
"""


async def _llm_responder(state: InvestigatorState) -> dict[str, Any]:
    model = resolve_model_alias("investigation")
    llm = make_chat_model("investigation", workload="advisory", temperature=0, max_tokens=investigation_settings().responder_output_tokens)

    # Defence-in-depth: every field surfaced here originated in attacker-
    # influenced data (alert payloads, banners, dark-web excerpts, LLM
    # summaries of the same). Sanitise scalars, cap list lengths, and wrap
    # the timeline blob in <UNTRUSTED_DATA> so the system prompt stays
    # authoritative.
    safe_alert = sanitize_text(state.alert_summary, max_len=2_000)
    safe_root_cause = sanitize_text(state.forensic.root_cause_hypothesis, max_len=1_000)
    safe_blast = sanitize_text(state.forensic.blast_radius, max_len=1_000)
    safe_mitre = sanitize_iterable_of_strings(state.recon.mitre_techniques, max_item_len=64, max_items=25)
    safe_actors = sanitize_iterable_of_strings(state.recon.threat_actors, max_item_len=128, max_items=25)
    timeline_blob = summarize_structure_for_llm(
        list(state.forensic.timeline[-5:]),
        label="timeline_tail",
        max_lines=35,
        max_depth=2,
    )

    prompt = (
        f"Alert: {safe_alert}\n\n"
        f"Root cause: {safe_root_cause}\n"
        f"Blast radius: {safe_blast}\n"
        f"Confidence: {state.forensic.confidence:.0%}\n"
        f"MITRE: {safe_mitre}\n"
        f"Threat actors: {safe_actors}\n\n"
        f"Timeline (last 5):\n{timeline_blob}"
    )
    explanation_append = format_explanation_guidance(
        state.raw_alert if isinstance(state.raw_alert, dict) else None
    )
    if explanation_append:
        # Prefer Suggested next steps when proposing containment actions.
        prompt = (
            f"{prompt}\n\n{explanation_append}\n\n"
            "Prioritise the Suggested next steps above when building "
            "recommended_actions and containment_steps."
        )
    from app.integrations.tkg.recon import history_prompt

    prompt += history_prompt(state)
    bundle_append = format_bundle_prompt_append(state.context_bundle)
    if bundle_append:
        prompt = f"{prompt}\n\n{bundle_append}"

    messages = [
        SystemMessage(content=_SYSTEM_PROMPT),
        HumanMessage(content=prompt),
    ]

    prompt_hash = state.log_llm_prompt(
        agent="ResponderAgent",
        prompt=[
            {"role": "system", "content": _SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ],
        model=model,
        purpose="responder: containment/eradication/recovery plan",
    )

    t0 = time.monotonic()
    try:
        response = await safe_ainvoke(llm, messages)
        content = response.content
        latency_ms = int((time.monotonic() - t0) * 1000)
        tokens = 0
        if hasattr(response, "response_metadata"):
            tokens = response.response_metadata.get("token_usage", {}).get("total_tokens", 0) or 0
        # The shared safe LLM boundary records the provider call exactly once.
        call_record = last_llm_call_record()
        cost_usd = call_record.cost_usd if call_record is not None else 0.0
        state.log_llm_response(
            agent="ResponderAgent",
            response=content if isinstance(content, str) else str(content),
            prompt_hash=prompt_hash,
            model=model,
            tokens_used=tokens,
            latency_ms=latency_ms,
            cost_usd=cost_usd,
        )
        return assessment(response, content, ('recommended_actions', 'containment_steps', 'eradication_steps', 'recovery_steps'))
    except Exception as exc:  # noqa: BLE001
        logger.warning("responder llm failed", error_type=type(exc).__name__)
        state.log(
            StepKind.ERROR,
            "ResponderAgent",
            "assessment_unavailable",
        )

    state.log_decision(
        agent="ResponderAgent",
        decision="default_high_risk_plan",
        reason="LLM unavailable; falling back to conservative high-risk containment template",
        confidence=0.3,
    )
    return {
        "recommended_actions": [],
        "containment_steps": ["Isolate affected systems immediately."],
        "eradication_steps": ["Remove identified malicious artefacts."],
        "recovery_steps": ["Restore from last known good backup."],
        "estimated_effort_hours": 8.0,
        "risk_level": "high",
        "summary": "Automated response plan generation was not available.",
    }


async def run_responder(state_dict: dict[str, Any]) -> dict[str, Any]:
    """LangGraph node."""
    state = InvestigatorState.from_dict(state_dict)
    t0 = time.monotonic()

    logger.info("responder_agent.start", case_id=state.case_id)

    llm_result = await _llm_responder(state)

    state.responder = ResponderPlan(
        recommended_actions=llm_result.get("recommended_actions", []),
        containment_steps=llm_result.get("containment_steps", []),
        eradication_steps=llm_result.get("eradication_steps", []),
        recovery_steps=llm_result.get("recovery_steps", []),
        estimated_effort_hours=float(llm_result.get("estimated_effort_hours", 0)),
        risk_level=llm_result.get("risk_level", "medium"),
        dry_run=True,
        summary=llm_result.get("summary", ""),
    )

    # Record the headline risk decision so auditors can see why we picked this level
    state.log_decision(
        agent="ResponderAgent",
        decision=f"risk_level={state.responder.risk_level}",
        reason=(
            f"Based on root cause '{state.forensic.root_cause_hypothesis}' with "
            f"forensic confidence {state.forensic.confidence:.0%} and blast radius "
            f"'{state.forensic.blast_radius}'."
        ),
        confidence=state.forensic.confidence,
    )

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    responder_in = state.forensic.model_dump()
    responder_out = state.responder.model_dump()
    state.log(
        StepKind.RESPONDER,
        "ResponderAgent",
        f"Generated {len(state.responder.recommended_actions)} recommended actions (risk={state.responder.risk_level}, dry_run=True)",
        duration_ms=elapsed_ms,
        input=responder_in,
        output=responder_out,
        input_hash=sha256_of(responder_in),
        output_hash=sha256_of(responder_out),
    )
    state.iteration += 1
    logger.info("responder_agent.done", case_id=state.case_id, ms=elapsed_ms)
    return state.to_dict()
