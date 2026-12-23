"""LLM-backed triage agent (Phase 8.6)."""

from __future__ import annotations

import os
from typing import Any
from uuid import UUID

import structlog
from langchain_core.messages import HumanMessage, SystemMessage

from app.investigator.prompt_sanitizer import sanitize_text, wrap_untrusted
from app.llm import safe_ainvoke
from app.llm.factory import make_chat_model, resolve_base_url
from app.llm.provider_errors import classify_llm_exception, is_auth_failure, is_retryable, sanitize_error_message
from app.prompt_serialization import format_extra_fields_for_llm
from app.prompting.envelope import make_nonce, scan_evidence_fields, system_rule
from app.runtime.contracts import AgentContext, AgentResult, Finding, NextTask
from app.runtime.engine.backend import RuntimeBackend
from app.runtime.engine.contract import ExecutionBudget, ExecutionMode, ExecutionRequest, Message
from app.runtime.playbooks import playbook_guidance_for_context, resolve_soc_doc_playbook_from_context

from .models import TriageResult
from .prompts import TRIAGE_SYSTEM_PROMPT, triage_prompt_meta
from .tool_runner import list_tools_for_agent, parse_json_response

logger = structlog.get_logger()

MAX_TRIAGE_RETRIES = int(os.getenv("AGENTIC_LLM_PARSE_RETRIES", "2"))


def is_llm_configured() -> bool:
    return bool(resolve_base_url()) and bool(os.getenv("OPENAI_API_KEY", "").strip())


def _build_alert_context(context: AgentContext) -> str:
    raw = dict(context.state.raw_alert or {})
    parts = [
        f"Title: {sanitize_text(str(context.objective or ''))}",
        f"Severity: {sanitize_text(str(context.state.severity or 'unknown'))}",
    ]
    if raw.get("description"):
        parts.append(f"Description: {sanitize_text(str(raw['description']))}")
    telemetry = raw.get("telemetry") or []
    if telemetry:
        parts.append(f"Telemetry events: {len(telemetry)}")
    extra = {k: v for k, v in raw.items() if k not in {"telemetry", "title", "description"}}
    if extra:
        parts.append("Additional fields:\n" + format_extra_fields_for_llm(extra))
    return wrap_untrusted("\n".join(parts), label="alert_telemetry")


async def run_llm_triage(
    context: AgentContext,
    registry: Any,
    *,
    agent_name: str = "triage",
    agent_version: str = "2.0",
    evaluation_backend: RuntimeBackend | None = None,
) -> AgentResult:
    """Execute LLM triage; raises on hard failure (caller may fallback)."""
    raw = context.state.raw_alert or {}
    injection = scan_evidence_fields((str(k), v) for k, v in raw.items() if isinstance(v, (str, int, float, list, dict)))
    nonce = make_nonce()
    tools = list_tools_for_agent(registry, agent_name)
    tool_names = [t["name"] for t in tools]
    alert_blob = _build_alert_context(context)
    soc_playbook = resolve_soc_doc_playbook_from_context(context)
    soc_playbook_guidance = playbook_guidance_for_context(context) or ""
    if soc_playbook is not None:
        context.metadata["soc_doc_playbook_id"] = soc_playbook.id
        context.metadata["soc_doc_playbook_mitre"] = soc_playbook.mitre_id
    if soc_playbook_guidance:
        context.metadata["soc_doc_playbook_guidance"] = soc_playbook_guidance
    playbook_section = ""
    if soc_playbook_guidance:
        playbook_section = f"\nSOC analyst playbook guidance:\n{soc_playbook_guidance}\n"
    user_prompt = f"{alert_blob}{playbook_section}\n\nAvailable read-only tools: {', '.join(tool_names)}\nRespond with JSON only."
    system_prompt = TRIAGE_SYSTEM_PROMPT + "\n\n" + system_rule(nonce)
    if evaluation_backend is not None:
        # Only the offline evaluator injects a backend. Never retry a remote turn.
        from app.runtime.engine.hermes import FIXTURE_TENANT

        if context.tenant_id != FIXTURE_TENANT or not context.metadata.get("shadow_mode"):
            raise ValueError("evaluation requires shadow mode")
        execution = await evaluation_backend.execute(
            ExecutionRequest(
                agent=agent_name,
                agent_version=agent_version,
                correlation_id=UUID(context.correlation_id),
                profile="soc-shadow",
                role="triage",
                mode=ExecutionMode.STRUCTURED,
                budget=ExecutionBudget(timeout_ms=min(context.constraints.timeout_ms, 60000)),
                messages=(Message(role="system", content=system_prompt), Message(role="user", content=user_prompt)),
            )
        )
        context.metadata["evaluation_usage"] = execution.usage.model_dump()
        if execution.error:
            raise ValueError(execution.error)
        triage_result = TriageResult.model_validate(parse_json_response(execution.text))
    else:
        triage_result = await _native_triage(system_prompt, user_prompt)
    uncertainties = list(triage_result.uncertainties)
    if injection.should_demote_to_l0:
        uncertainties.append("prompt_injection_detected_in_telemetry")
    finding = Finding(
        statement=f"classification={triage_result.classification}",
        evidence_ids=[],
        confidence=triage_result.confidence,
        mitre_techniques=[],
    )
    context.metadata["triage_result"] = triage_result.model_dump(mode="json")
    context.metadata["execution_mode"] = "LLM"
    context.metadata["prompt_meta"] = triage_prompt_meta()
    reasoning_summary = (
        f"LLM triage classification={triage_result.classification} "
        f"confidence={triage_result.confidence:.2f} "
        f"hypotheses={len(triage_result.hypotheses)}"
    )
    return AgentResult(
        status="success",
        findings=[finding],
        evidence=[],
        next_tasks=[NextTask(agent="investigation", objective="collect_evidence", priority=1)],
        confidence=triage_result.confidence,
        reasoning=reasoning_summary,
        uncertainty=uncertainties,
    )


async def _native_triage(system_prompt: str, user_prompt: str) -> TriageResult:
    llm = make_chat_model("triage", workload="registry", temperature=0.0, max_tokens=768)
    triage_result: TriageResult | None = None
    last_error: str | None = None
    from app.runtime.engine.dispatch import current

    for attempt in range(1 if current.get() or getattr(llm, "_soc_profile", None) else MAX_TRIAGE_RETRIES + 1):
        try:
            response = await safe_ainvoke(
                llm,
                [
                    SystemMessage(content=system_prompt),
                    HumanMessage(content=user_prompt),
                ],
            )
            data = parse_json_response(str(response.content))
            triage_result = TriageResult.model_validate(data)
            break
        except Exception as exc:  # noqa: BLE001
            classified = classify_llm_exception(exc)
            last_error = sanitize_error_message(str(exc))
            if is_auth_failure(classified):
                raise classified from exc
            if not is_retryable(classified) or attempt >= MAX_TRIAGE_RETRIES:
                logger.warning("llm_triage_failed", attempt=attempt, error_type=type(exc).__name__, category=classified.category)
                break
            logger.warning("llm_triage_retry", attempt=attempt, error_type=type(exc).__name__, category=classified.category)
    if triage_result is None:
        raise RuntimeError(last_error or "llm_triage_failed")
    return triage_result
