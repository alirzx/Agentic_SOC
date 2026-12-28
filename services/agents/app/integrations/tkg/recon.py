"""Bounded historical lookup and reassessment inside the investigator Recon node."""

import asyncio
import hmac
import json
import os
from typing import Literal
from uuid import UUID

import asyncpg
import httpx
import structlog
from langchain_core.messages import HumanMessage, SystemMessage
from openai import APIError
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.investigator.prompt_sanitizer import sanitize_text, sanitize_value, wrap_untrusted
from app.investigator.tools import extract_iocs
from app.llm import safe_ainvoke
from app.llm.factory import make_chat_model
from app.llm.prompt_registry import default_registry
from app.privacy.context import PrivacyConfigurationError, current_privacy_gateway, privacy_required
from app.privacy.remote import RemotePrivacyError
from app.runtime.tools import ToolContext, ToolPermissionDenied

from .binding import Binding, BindingError, tls_context
from .budget import ModelBudgetStop
from .tools import SCHEMAS, Limits, Session, active, case_grant, grant

logger = structlog.get_logger()


def verify_grant(signature, workspace, resource, *, case=False):
    key = os.getenv("AISOC_AGENTS_TENANT_SIGNING_KEY", "").encode()
    if len(key) < 32 or not signature or len(signature) != 64 or not signature.isascii():
        return None
    try:
        pair = UUID(workspace), UUID(resource)
    except (ValueError, TypeError):
        return None
    purpose = "tkg-case-v1" if case else "tkg-read-v1"
    expected = hmac.digest(key, f"{purpose}/{pair[0]}/{pair[1]}".encode(), "sha256").hex()
    return pair if hmac.compare_digest(expected, signature) else None


def protected(workspace):
    gateway = current_privacy_gateway()
    return privacy_required() and gateway is not None and str(gateway.tenant_id) == str(workspace)


_SOC_VERDICTS = {"true_positive", "benign_true_positive", "false_positive", "benign", "needs_review"}
_DERIVED_LABELS = {
    "soc_verdict": _SOC_VERDICTS,
    "soc_human_override": _SOC_VERDICTS,
    "soc_confidence_semantics": {"soc_reported_score_0_1"},
    "soc_review_status": {"pending", "approved", "rejected", "overridden"},
    "soc_decision_source": {"llm", "deterministic", "cached", "memory", "override"},
    "soc_tier": {"llm", "deterministic", "cached", "memory", "override"},
    "soc_severity": {"info", "low", "medium", "high", "critical"},
    "soc_status": {"new", "triaged", "investigating", "contained", "resolved", "closed"},
    "soc_creation_method": {"graph_correlation", "graph_correlation_manual", "agentic_funnel", "manual", "system"},
}
_DERIVED_COUNTS = {"soc_alert_count", "soc_binding_alert_count", "soc_part", "soc_part_count", "soc_revision"}


def derived_value(predicate, value):
    key = predicate.casefold().replace(" ", "_") if isinstance(predicate, str) else ""
    # The native Statements graph wraps literal values in an object.
    if isinstance(value, dict) and value.keys() == {"value"}:
        value = value["value"]
    if key in _DERIVED_LABELS and isinstance(value, str) and value in _DERIVED_LABELS[key]:
        return value
    if key == "soc_case_revision_id" and isinstance(value, str) and len(value) == 36:
        try:
            return str(UUID(value))
        except ValueError:
            return None
    if key in _DERIVED_COUNTS:
        if type(value) is int and 0 <= value <= 2**31 - 1:
            return value
        if isinstance(value, str) and len(value) <= 10 and value.isascii() and value.isdecimal():
            number = int(value)
            return number if number <= 2**31 - 1 else None
    if key == "soc_confidence" and type(value) in (str, int, float):
        try:
            score = float(value)
        except ValueError:
            return None
        if 0 <= score <= 1:
            return score
    return None


def prompt_evidence(items, excerpt_chars=360, *, derived_context=False):
    """Project selected graph fields and bounded untrusted Search excerpts for DLP."""
    import re
    from datetime import datetime

    result = []
    for item in items:
        doc = item.get("data") or {}
        view = {
            "kb_id": item.get("kb_id"),
            "source_id": item.get("source_id"),
            "tool": item["tool"],
            "status": item["status"],
            "truncated": doc.get("truncated") is True or (doc.get("bounds") or {}).get("truncated") is True,
            "entity_type": doc.get("entity_type"),
            "conflict": bool(doc.get("conflicts")),
            "evidence_status": (doc.get("evidence") or {}).get("status"),
            "evidence_references": [],
            "facts": [],
            "candidates": [],
        }
        if item.get("seed_id"):
            view["seed_id"] = item["seed_id"]
        if doc.get("knowledge_time"):
            view["knowledge_time"] = doc["knowledge_time"]
        if doc.get("requested_entity") or doc.get("entity_id"):
            view["subject_id"] = doc.get("requested_entity") or doc.get("entity_id")
        retrieval = doc.get("retrieval") or {}
        if item["tool"] == "tkg.search_history" and isinstance(retrieval, dict):
            view["retrieval"] = {field: retrieval[field] for field in (
                "dense_executed", "dense_fallback_reason", "lexical_method", "reranker_status", "score_type", "fallback_reason", "final_order",
            ) if isinstance(retrieval.get(field), (str, bool))}
        for target, rows in (
            ("facts", doc.get("facts", [])),
            ("candidates", doc.get("candidates", [])),
            ("candidates", doc.get("results", [])),
        ):
            for rank, row in enumerate(rows[:20], 1):
                entry = {}
                for key in ("id", "entity_id", "subject_id", "object_id", "other_id", "fact_id", "document_id", "chunk_id"):
                    try:
                        entry[key] = str(UUID(str(row.get(key))))
                    except ValueError:
                        pass
                for key in ("valid_from", "valid_to", "recorded_at", "invalidated_at"):
                    if isinstance(row.get(key), str):
                        try:
                            entry[key] = datetime.fromisoformat(row[key]).isoformat()
                        except ValueError:
                            pass
                if row.get("direction") in ("in", "out"):
                    entry["direction"] = row["direction"]
                for flag in ("inferred", "stale", "corrected"):
                    if isinstance(row.get(flag), bool):
                        entry[flag] = row[flag]
                if row.get("contested"):
                    entry["contested"] = True
                literal = row.get("object_value")
                predicate = row.get("predicate_key") or row.get("predicate_label")
                if derived_context and isinstance(predicate, str) and predicate.casefold().replace(" ", "_") == "part_of_case":
                    entry["membership_completeness"] = "unverified_graph_slice"
                is_soc_value = isinstance(predicate, str) and predicate.casefold().replace(" ", "_").startswith("soc_")
                if is_soc_value:
                    if derived_context and (value := derived_value(predicate, literal)) is not None:
                        entry["object_value"] = value
                        entry["interpretation"] = "attributed_soc_record"
                elif type(literal) in (bool, int, float):
                    entry["object_value"] = literal
                for key in ("predicate_key", "predicate_label", "other_type", "entity_type"):
                    value = row.get(key)
                    if isinstance(value, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_ -]{0,63}", value):
                        entry[key] = value
                documents = []
                for candidate in row.get("document_ids", [])[:10]:
                    try:
                        documents.append(str(UUID(str(candidate))))
                    except ValueError:
                        continue
                if documents:
                    entry["document_ids"] = documents
                host = row.get("other_name")
                if (
                    str(row.get("other_type", "")).lower() in {"host", "hostname"}
                    and isinstance(host, str)
                    and re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host)
                ):
                    entry["endpoint"] = "host=" + host
                if item["tool"] == "tkg.search_history" and row.get("document_id"):
                    entry["rank"] = rank
                    if row.get("candidate_id"):
                        entry["candidate_id"] = row["candidate_id"]
                    text = row.get("text")
                    # Credentials can be arbitrary text. Omit suspicious excerpts locally
                    # and send the remaining bounded untrusted content through DLP.
                    if isinstance(text, str) and not re.search(
                        r"(?i)password|credential|api[_ -]?key|token|secret|bearer|private key", text
                    ):
                        entry["semantic_excerpt"] = sanitize_text(text, max_len=excerpt_chars)
                    elif isinstance(text, str):
                        entry["excerpt_status"] = "omitted_by_local_filter"
                    entry["identity_status"] = "unverified"
                view[target].append(entry)
        references = doc.get("evidence_references") or (doc.get("evidence") or {}).get("references", [])
        for reference in references[:20]:
            if not isinstance(reference, dict):
                continue
            source = reference.get("source") or reference
            try:
                view["evidence_references"].append(
                    {
                        "fact_id": str(UUID(reference["fact_id"])),
                        "document_id": str(UUID(source["document_id"])),
                        "chunk_id": str(UUID(source["chunk_id"])),
                    }
                )
            except (KeyError, ValueError, TypeError):
                continue
        linked = {row["fact_id"] for row in view["evidence_references"]}
        if view["kb_id"] and not view["conflict"]:
            for fact in view["facts"]:
                fact_id = fact.get("id") or fact.get("fact_id")
                if fact_id in linked and not (fact.get("contested") or fact.get("stale")):
                    fact["citation_ref"] = f"{view['kb_id']}/{fact_id}"
        result.append(view)
    return result


def pack_context(metadata, observations, budget, *, selected=None):
    """Keep the wire JSON complete even when observations exceed the budget."""
    def render(value):
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False)

    core = ("stop_reason", "historical_status", "coverage", "tool_calls_left", "requests_left",
            "examined", "authorized_case_root", "last_planner_error")
    state = {key: sanitize_value(metadata[key]) for key in core if key in metadata}
    packed = {"state": state, "evidence": [], "omitted": len(observations), "omitted_state_fields": 0}
    # Reserve the structural fields; add optional metadata one field at a time.
    for key in ("planner_budget", "recent_rejections", "objectives", "seeds", "alert", "queries_completed", "retryable_queries"):
        if key in metadata:
            state[key] = sanitize_value(metadata[key], max_field_len=1000)
            if len(render(packed).encode()) > budget:
                state.pop(key)
                packed["omitted_state_fields"] += 1
    seen = set()
    examined = set(metadata.get("examined") or ())
    ranked = sorted(reversed(observations), key=lambda item: (
        not (item.get("conflict") or any(fact.get("contested") for fact in item.get("facts", []))),
        not (item.get("seed_id") in examined),
    ))
    for observation in ranked:
        projected = sanitize_value(observation, max_field_len=1000)
        key = render(projected)
        if key in seen:
            continue
        packed["evidence"].append(projected)
        packed["omitted"] -= 1
        if len(render(packed).encode()) > budget:
            packed["evidence"].pop()
            packed["omitted"] += 1
        else:
            seen.add(key)
    if selected is not None:
        selected.extend(packed["evidence"])
    return wrap_untrusted(render(packed), label="tkg_evidence")


def history_prompt(state, *, assessment=False):
    history = state.recon.history
    if not history or not protected(state.tenant_id):
        return ""
    prompt_name = "recon.final_assessment" if assessment else "recon.evidence_policy"
    prompt = default_registry().get(prompt_name).text
    selected = []
    content = pack_context(history, prompt_evidence(history.get("evidence", []), history.get("excerpt_chars", 360),
                                                    derived_context=history.get("derived_context", False)),
                           history.get("context_tokens", 8000), selected=selected)
    if not assessment:
        return "\n" + prompt + content
    history["citation_evidence"] = {}
    for observation in selected:
        for fact in observation.get("facts", []):
            ref = fact.get("citation_ref")
            if not ref:
                continue
            history["citation_evidence"][ref] = {
                "entities": [uid for uid in (observation.get("subject_id"), fact.get("subject_id"), fact.get("other_id"),
                                             fact.get("object_id")) if uid],
                "knowledge_time": observation.get("knowledge_time"),
            }
    return "\n" + prompt + content


def references(evidence):
    refs = []
    for item in evidence:
        doc = item.get("data") or {}
        for field in ("facts", "results"):
            for row in doc.get(field, []):
                if not isinstance(row, dict):
                    continue
                value = row.get("id") or row.get("fact_id") or row.get("document_id")
                try:
                    ref = f"{item['kb_id']}/{UUID(str(value))}"
                except ValueError:
                    continue
                if ref not in refs:
                    refs.append(ref)
    return refs


def validate_historical_claims(value, history):
    """Retain bounded claims whose supplied citations all belong to this run."""
    if not isinstance(value, list):
        return []
    permitted = history.get("citation_evidence", {})
    accepted = []
    for claim in value[:8]:
        if not isinstance(claim, dict):
            continue
        text, citations = claim.get("claim"), claim.get("citations")
        if not isinstance(text, str) or not text.strip() or not isinstance(citations, list) or not 1 <= len(citations) <= 5:
            continue
        if any(not isinstance(ref, str) or ref not in permitted for ref in citations):
            continue
        entity = claim.get("entity_id")
        knowledge_time = claim.get("knowledge_time")
        if entity and not all(entity in permitted[ref]["entities"] for ref in citations):
            continue
        if knowledge_time and not all(knowledge_time == permitted[ref]["knowledge_time"] for ref in citations):
            continue
        accepted.append({"claim": sanitize_text(text, max_len=400), "citations": list(dict.fromkeys(citations)),
                         "status": "requires_analyst_review"})
    return accepted


def planner_state(session, now):
    """Expose conservative capacity without including query text or provider data."""
    limits = session.limits
    remaining = {
        "calls": max(0, limits.max_llm_calls - session.model_budget.provider_calls - 1),
        "tokens": max(0, limits.max_model_tokens - session.model_budget.tokens
                      - limits.assessment_reserved_input - limits.assessment_tokens),
    }
    if session.exploration_deadline is not None:
        remaining["milliseconds"] = max(0, int((session.exploration_deadline - now) * 1000))
    rejected = [item["status"] for item in session.evidence[-8:]
                if item.get("status") in ("visited_or_depth_limit", "unverified_entity",
                                          "unauthorized_seed", "no_source_binding")]
    return {"planner_budget": remaining, "recent_rejections": rejected[-3:]}


async def choose(state, session):
    limits = session.limits
    schemas = {name: schema.model_json_schema() for name, schema in SCHEMAS.items()}
    for schema in schemas.values():
        schema.pop("title", None)
        for field in schema.get("properties", {}).values():
            field.pop("title", None)
    last = session.evidence[-1] if session.evidence else {}
    repair = REPAIR_HINTS.get(last.get("status")) if last.get("tool") == "planner" else None
    prompts = default_registry()
    guidance = "\n".join(prompts.get("recon." + name).text for name in (
        "system", "planner", "tool_guide", "evidence_policy",
        *(("case_investigation",) if session.case_bindings else ())
    )) + "\nTool argument schemas:\n" + json.dumps(schemas, separators=(",", ":"))
    guidance += ('\nExample terminal reply: {"action":"conclude"}. Omit tool and arguments on terminal replies.'
                 '\nExample read shape: {"action":"call_tool","tool":"resolve_entity","arguments":{"seed_id":"seed-1"}}.'
                 ' Only request an issued, unexamined seed. Use exact schema keys without a tkg. prefix.')
    content = pack_context(
        {**planner_state(session, asyncio.get_running_loop().time()),
         "alert": state.alert_summary[:1000], "seeds": session.seed_metadata or list(session.seeds),
         "examined": sorted(session.examined), "authorized_case_root": bool(session.case_bindings), "tool_calls_left": limits.max_tool_calls - session.calls,
         "requests_left": limits.max_transport_requests - session.requests, "objectives": session.objectives,
         "last_planner_error": repair,
         "queries_completed": len(session.seen), "retryable_queries": len(session.memory.retryable_queries)},
        prompt_evidence(session.evidence, limits.semantic_excerpt_chars, derived_context=limits.derived_context_enabled), limits.history_context_tokens,
    )
    llm = make_chat_model(
        "recon", temperature=0, max_tokens=limits.max_planner_output_tokens,
        workload="planner",
        max_retries=0, timeout=limits.planner_timeout_seconds,
    )
    response = await safe_ainvoke(
        llm, [SystemMessage(content=guidance), HumanMessage(content=content)],
        admit_provider_call=session.model_budget.guard(final=False),
    )
    if (getattr(response, "response_metadata", None) or {}).get("finish_reason") in {"length", "max_tokens"}:
        raise PlannerTruncated()
    return response.content


class PlannerTruncated(ValueError):
    """Provider stopped at its completion limit."""


REPAIR_HINTS = {
    "malformed_json": "Return one JSON object with quoted keys and values. Omit surrounding prose.",
    "invalid_reasoning_schema": "Use the declared action and fields. Omit unsupported fields.",
    "invalid_action": "Use a declared action only.",
    "unknown_tool": "Use one exact tool name from the schemas without a prefix.",
    "unexpected_arguments": "Omit tool fields on terminal actions. Use only declared parameters on calls.",
    "invalid_tool_arguments": "Check the selected tool's required fields and types.",
    "invalid_action_use_schema": "Use the selected tool's exact argument names, or conclude without tool fields.",
    "planner_output_truncated": "Use only action, tool and arguments. Omit optional planning fields.",
}


def parse_planner_step(payload):
    if isinstance(payload, list):
        if not payload or any(not isinstance(block, dict) or block.get("type") != "text"
                              or not isinstance(block.get("text"), str) for block in payload):
            raise ValueError("invalid_reasoning_schema")
        payload = "".join(block["text"] for block in payload)
    if isinstance(payload, str):
        payload = payload.strip()
        # Some providers wrap a single structured reply even at temperature 0.
        for opener in ("```json\n", "```\n"):
            if payload.startswith(opener) and payload.endswith("\n```"):
                payload = payload[len(opener):-4].strip()
                break
    return ReasoningStep.model_validate_json(payload)


def history_search_anchor(state):
    iocs = extract_iocs(state.alert_summary)
    if iocs:
        return iocs[0]["value"]
    raw = getattr(state, "raw_alert", None)
    if isinstance(raw, dict):
        for key in ("rule_name", "rule_id"):
            value = raw.get(key)
            if value is None and isinstance(raw.get("llm_payload"), dict):
                value = raw["llm_payload"].get(key)
            if isinstance(value, str) and value.strip():
                return sanitize_text(value, max_len=120)
    return None


class ReasoningStep(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["call_tool", "conclude", "insufficient_evidence", "budget_stop"]
    tool: str | None = None
    arguments: dict = Field(default_factory=dict)
    objective_id: str | None = Field(None, max_length=40)
    evidence_gap: str | None = Field(None, max_length=240)
    expected_observation: str | None = Field(None, max_length=240)
    hypothesis: str | None = Field(None, max_length=240)
    question_status: Literal["open", "resolved"] = "open"


def coverage(session):
    resolved = {}
    pending = {seed for seed, metadata in session.seed_metadata.items() if metadata.get("pending")}
    contexts, complete_contexts = set(), set()
    for item in session.evidence:
        seed = item.get("seed_id")
        doc = item.get("data") or {}
        if seed and item["status"] == "resolved" and doc.get("candidates"):
            resolved[seed] = (item.get("binding_id"), doc["candidates"][0]["entity_id"])
        elif seed and item["status"] == "pending_materialization":
            pending.add(seed)
        elif item.get("current_context") and item["status"] in {"complete", "partial"}:
            pair = (item.get("binding_id"), doc.get("requested_entity"))
            contexts.add(pair)
            if item["status"] == "complete":
                complete_contexts.add(pair)
    pending.difference_update(resolved)
    retained = len(session.seeds)
    examined = len(session.examined)
    omitted = session.case_eligible - retained
    complete = bool(retained and not omitted and examined == retained)
    return {
        "case_alerts": session.case_total,
        "eligible_seeds": session.case_eligible,
        "eligible_seeds_retained": retained,
        "examined_seeds": examined,
        "resolved_seeds": len(resolved),
        "unresolved_seeds": examined - len(set(resolved) | (pending & session.examined)),
        "pending_seeds": len(pending),
        "context_seeds": sum(pair in contexts for pair in resolved.values()),
        "complete_context_seeds": sum(pair in complete_contexts for pair in resolved.values()),
        "omitted_seeds": omitted,
        "binding_count": len(session.bindings),
        "omitted_bindings": session.omitted_bindings,
        "complete_seed_examination": complete,
        "complete_case_coverage": bool(complete and session.case_total == retained and not session.omitted_bindings
                                       and session.case_revision_counts is None),
        "complete_case_revisions": (session.case_revision_counts or {}).get("complete_bound_revision", 0),
        "incomplete_case_revisions": sum(count for state, count in (session.case_revision_counts or {}).items()
                                         if state != "complete_bound_revision"),
        "case_graph_snapshot_unverified": session.case_revision_counts is not None,
    }


def history_status(stats, observations, stop):
    if stop in {"cancelled", "privacy_unavailable", "invalid_configuration", "unauthorized_scope"}:
        return stop
    usable = [item for item in observations if item.get("data")]
    if any(item.get("status") in {"ambiguous", "ambiguous_resolution"} for item in observations):
        return "partial"
    for item in usable:
        retrieval = item["data"].get("retrieval")
        if isinstance(retrieval, dict) and (
            retrieval.get("dense_fallback_reason") or retrieval.get("reranker_status") in {"fallback", "unavailable"}
        ):
            return "partial"
    if not usable and stats["pending_seeds"]:
        return "pending_materialization"
    if not usable:
        if stop.endswith(("budget", "deadline")):
            return "budget_exhausted"
        return "empty" if stop == "no_authorized_seed" else "unavailable"
    if all(item["status"] in {"empty", "not_found", "unresolved", "no_match"} for item in usable):
        if any(item.get("status") in {"partial", "unavailable", "invalid_response", "binding_credential_unavailable",
                                      "context_truncated"} for item in observations):
            return "partial"
        return "pending_materialization" if stats["pending_seeds"] else "empty"
    if stats["complete_seed_examination"] and stats["complete_context_seeds"] == stats["eligible_seeds_retained"] and not any(
        item["status"] in {"partial", "unavailable", "context_truncated"} or (item.get("data") or {}).get("truncated")
        for item in observations
    ) and not stats["omitted_bindings"] and not stats.get("case_graph_snapshot_unverified") and stop in {"assessed", "conclude"}:
        return "complete"
    return "partial"


def public_history_observations(observations):
    # Preserve candidate provenance in the run evidence. Free-form Search text
    # is specific to the bounded protected model turn.
    return [
        {**item, "data": {**item["data"], "results": [
            {key: row[key] for key in ("document_id", "chunk_id", "candidate_id") if key in row}
            for row in item["data"]["results"]
        ]}}
        if item["tool"] == "tkg.search_history" and item.get("data") else item
        for item in observations
    ]


async def reason(state, session, registry, assess, planner=choose):
    limits = session.limits
    ctx = ToolContext(
        tenant_id=str(session.workspace), incident_id=state.case_id, agent_name="ReconAgent", max_tool_calls=limits.max_tool_calls,
    )
    token = active.set(session)
    clock = asyncio.get_running_loop()
    started = clock.time()
    deadline = started + limits.timeout_seconds
    reserve = min(limits.assessment_timeout_seconds, limits.timeout_seconds)
    llm_calls = 0
    planner_attempts = 0
    planner_failure = None
    preflight_tool_calls = 0
    assessment_status = "not_started"
    repairs_remaining = limits.planner_repair_attempts
    no_progress = 0
    outcome = "iteration_budget" if limits.loop_enabled else "assessed"
    pending = session.pending_anchor is not None

    def snapshot(*, final=False):
        stats = coverage(session)
        # Preserve an assessment's model-visible citation catalog across finalization.
        scoped = state.recon.history.get("citation_evidence", {})
        return {
            "evidence": public_history_observations(session.evidence) if final else session.evidence,
            "citations": [] if pending else references(session.evidence),
            "citation_evidence": scoped,
            "status": outcome,
            "stop_reason": outcome,
            "historical_status": history_status(stats, session.evidence, outcome),
            "profile": limits.profile,
            "limits": {"tools": limits.max_tool_calls, "requests": limits.max_transport_requests,
                       "model_calls": limits.max_llm_calls, "model_tokens": limits.max_model_tokens},
            "context_tokens": limits.history_context_tokens,
            "derived_context": limits.derived_context_enabled,
            "excerpt_chars": limits.semantic_excerpt_chars,
            "coverage": stats,
            "tool_calls": session.calls,
            "tool_requests": session.requests,
            "llm_calls": llm_calls,
            "planner_attempts": planner_attempts,
            "planner_failure": planner_failure,
            "preflight_tool_calls": preflight_tool_calls,
            "assessment_status": assessment_status,
            "provider_calls": session.model_budget.provider_calls,
            "reserved_tokens_charged": session.model_budget.tokens,
            "admitted_tokens": session.model_budget.admitted_tokens,
            "reported_tokens": session.model_budget.reported_tokens,
            "reported_calls": session.model_budget.reported_calls,
            "reported_input_tokens": session.model_budget.reported_input_tokens,
            "reported_output_tokens": session.model_budget.reported_output_tokens,
            "reported_cost_usd": session.model_budget.reported_cost,
            "cost_ceiling_usd": limits.max_cost_usd,
            "unknown_input_usd_per_1k": limits.unknown_input_usd_per_1k,
            "unknown_output_usd_per_1k": limits.unknown_output_usd_per_1k,
            "estimated_cost_usd": session.model_budget.estimated_cost,
        }

    async def activity(event, **details):
        from app.api.investigation_run_store import record_activity
        await record_activity(state.run_id, session.workspace, "recon", event, **details)

    async def explore(name, args):
        await activity("tool_started", operation=name)
        begin = clock.time()
        try:
            async with asyncio.timeout(max(0, deadline - clock.time() - reserve)):
                result = await registry.execute("tkg." + name, args, ctx)
        except Exception:
            await activity("tool_failed", operation=name, duration_ms=round((clock.time() - begin) * 1000))
            raise
        statuses = {row.get("status") for row in result}
        if statuses & {"invalid_response", "unavailable", "binding_credential_unavailable"}:
            event = "tool_failed"
        elif not result or statuses <= {
            "visited_or_depth_limit", "call_budget", "unauthorized_seed", "unverified_entity", "no_source_binding",
        }:
            event = "tool_skipped"
        else:
            event = "tool_completed"
        outcome = next(iter(statuses)) if len(statuses) == 1 else ("partial" if statuses else "empty")
        count = sum(len(data[key]) for row in result if (data := row.get("data"))
                    for key in ("facts", "results", "candidates") if isinstance(data.get(key), list))
        await activity(event, operation=name, duration_ms=round((clock.time() - begin) * 1000),
                       outcome=outcome, result_count=min(count, 1000))
        return result

    async def preflight(name, args):
        nonlocal preflight_tool_calls
        preflight_tool_calls += 1
        await explore(name, args)

    session.exploration_deadline = deadline - reserve
    try:
        try:
            if pending:
                outcome = "pending_materialization"
                if limits.preflight_enabled and session.bindings:
                    await activity("preflight_started")
                    await preflight("search_history", {"q": session.pending_anchor, "top_k": limits.max_results})
                    await activity("preflight_completed")
            elif limits.preflight_enabled and session.bindings:
                await activity("preflight_started")
                if session.case_bindings and session.calls < limits.max_tool_calls - 1:
                    await preflight("resolve_entity", {"case_root": True})
                for seed_id in list(session.seeds)[:min(limits.preflight_seeds, max(0, limits.max_tool_calls - 1))]:
                    if session.calls >= limits.max_tool_calls - 1:
                        break
                    await preflight("resolve_entity", {} if seed_id == "seed-1" else {"seed_id": seed_id})
                for entity in dict.fromkeys(entity for _, entity in session.depth):
                    if session.calls >= max(0, limits.max_tool_calls - 1):
                        break
                    await preflight("get_entity_context", {"entity": entity})
                anchor = history_search_anchor(state)
                if anchor and session.calls < limits.max_tool_calls - 1:
                    await preflight("search_history", {"q": anchor, "top_k": limits.max_results})
                await activity("preflight_completed")
            for _ in range(limits.max_iterations if limits.loop_enabled and session.bindings and (session.seeds or session.case_bindings) and not pending else 0):
                if clock.time() >= deadline - reserve:
                    outcome = "exploration_deadline"
                    break
                if session.calls >= limits.max_tool_calls:
                    outcome = "tool_budget"
                    break
                if session.requests >= limits.max_transport_requests:
                    outcome = "transport_budget"
                    break
                if llm_calls + 1 >= limits.max_llm_calls:
                    outcome = "llm_budget"
                    break
                llm_calls += 1
                planner_attempts += 1
                try:
                    async with asyncio.timeout(min(limits.planner_timeout_seconds, max(0, deadline - clock.time() - reserve))):
                        await activity("planner_started", iteration=planner_attempts)
                        step = parse_planner_step(await planner(state, session))
                        await activity("planner_completed", iteration=planner_attempts)
                    if step.action != "call_tool":
                        if step.model_fields_set & {"tool", "arguments"}:
                            raise ValueError("unexpected arguments")
                        outcome = step.action
                        break
                    if step.tool not in SCHEMAS:
                        raise ValueError("unknown tool")
                    SCHEMAS[step.tool].model_validate(step.arguments)
                    output = await explore(step.tool, step.arguments)
                    if any(row.get("status") in {"unauthorized_seed", "unverified_entity"} for row in output):
                        planner_failure = outcome = "unauthorized_request"
                        break
                except ToolPermissionDenied:
                    planner_failure = outcome = "unauthorized_request"
                    break
                except (ValueError, TypeError) as exc:
                    category = "invalid_reasoning_schema"
                    if isinstance(exc, PlannerTruncated):
                        category = "planner_output_truncated"
                    elif isinstance(exc, ValidationError):
                        errors = exc.errors(include_input=False)
                        if any(e["type"] == "json_invalid" for e in errors):
                            category = "malformed_json"
                        elif any(e["loc"] == ("action",) and e["type"] == "literal_error" for e in errors):
                            category = "invalid_action"
                        elif any(e["type"] == "extra_forbidden" for e in errors):
                            category = "unexpected_arguments"
                        elif exc.title in {schema.__name__ for schema in SCHEMAS.values()}:
                            category = "invalid_tool_arguments"
                    elif str(exc) == "unknown tool":
                        category = "unknown_tool"
                    elif str(exc) == "unexpected arguments":
                        category = "unexpected_arguments"
                    planner_failure = category
                    session.evidence.append({"tool": "planner", "status": category})
                    if not repairs_remaining:
                        outcome = "invalid_reasoning_step"
                        break
                    repairs_remaining -= 1
                    continue
                if step.objective_id:
                    session.objectives[step.objective_id] = {
                        "evidence_gap": sanitize_text(step.evidence_gap or "", max_len=240),
                        "expected_observation": sanitize_text(step.expected_observation or "", max_len=240),
                        "hypothesis": sanitize_text(step.hypothesis or "", max_len=240),
                        "question_status": step.question_status,
                        "last_outcome": output[0]["status"] if output else "empty",
                    }
                stalled = not output or all(row["status"] in {
                    "visited_or_depth_limit", "call_budget", "unverified_entity", "unauthorized_seed", "no_source_binding",
                } for row in output)
                no_progress = no_progress + 1 if stalled else 0
                if no_progress >= 2:
                    outcome = "no_progress"
                    break
        except TimeoutError:
            outcome = "exploration_deadline"
        except ModelBudgetStop as exc:
            outcome = str(exc)
        except (PrivacyConfigurationError, RemotePrivacyError):
            outcome = "privacy_unavailable"
            return {"summary": "Historical assessment paused because the private model boundary was unavailable."}
        except (asyncpg.PostgresError, httpx.TransportError, APIError) as exc:
            outcome = "history_dependency_unavailable"
            logger.warning("tkg.recon.degraded", error_type=type(exc).__name__)
        if not session.seeds and not session.case_bindings:
            outcome = "no_authorized_seed"
        elif not session.bindings:
            outcome = "no_workspace_binding"
        llm_calls += 1
        assessment_status = "started"
        session.memory.stop_reason = outcome
        state.recon.history = snapshot()
        try:
            async with asyncio.timeout(min(limits.assessment_timeout_seconds, max(0, deadline - clock.time()))):
                result = await assess(state)
                assessment_status = result.pop("_assessment_outcome", "returned_result")
                return result
        except ModelBudgetStop as exc:
            outcome = str(exc)
        except TimeoutError:
            outcome = "assessment_deadline"
        except (PrivacyConfigurationError, RemotePrivacyError):
            outcome = "privacy_unavailable"
        assessment_status = "failed"
        return {"summary": "Historical assessment could not complete within its configured protections."}
    except asyncio.CancelledError:
        outcome = "cancelled"
        if assessment_status == "started":
            assessment_status = "cancelled"
        raise
    except Exception:
        outcome = "internal_error"
        if assessment_status == "started":
            assessment_status = "failed"
        raise
    finally:
        session.memory.stop_reason = outcome
        state.recon.history = snapshot(final=True)
        active.reset(token)
        await activity("recon_stopped", outcome=state.recon.history["historical_status"])
        logger.info("tkg.recon.completed", run_id=str(state.run_id), stop_reason=outcome,
                    elapsed_ms=round((clock.time() - started) * 1000), tool_calls=session.calls,
                    requests=session.requests, provider_calls=session.model_budget.provider_calls)


CASE_SEEDS = """
WITH owned_case AS (
    SELECT id,alert_ids FROM aisoc_cases WHERE id=$2 AND tenant_id=$1
), members AS (
    SELECT a.id,a.connector_id,a.connector_type,a.severity,a.event_time
    FROM alerts a CROSS JOIN owned_case c
    WHERE a.tenant_id=$1 AND (a.case_id=c.id OR
          (a.case_id IS NULL AND a.id=ANY(c.alert_ids)))
), eligible AS (
    SELECT m.* FROM members m
    WHERE EXISTS (SELECT 1 FROM workspace_tkg_bindings b
                  WHERE b.tenant_id=$1 AND b.connector_id=m.connector_id AND b.enabled AND b.source_system='splunk')
      AND NOT EXISTS (SELECT 1 FROM case_alert_scopes s WHERE s.tenant_id=$1 AND s.case_id=$2
                      AND s.excluded_alert_ids ? m.id::text)
), ranked AS (
    SELECT e.*, row_number() OVER (PARTITION BY connector_id ORDER BY
      CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,
      event_time DESC NULLS LAST,id) AS source_rank
    FROM eligible e
)
SELECT roots.*,(SELECT count(*) FROM members) AS total,(SELECT count(*) FROM eligible) AS eligible,
       EXISTS (SELECT 1 FROM owned_case) AS owned,
       EXISTS (SELECT 1 FROM tkg_alert_deliveries d WHERE d.tenant_id=$1 AND d.alert_row_id=roots.id
               AND d.state='pending_materialization') AS pending
FROM (VALUES (1)) anchor(dummy)
LEFT JOIN LATERAL (
    SELECT * FROM ranked ORDER BY source_rank,
        CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,
        event_time DESC NULLS LAST,id LIMIT $3
) roots ON TRUE
"""


SCOPED_SEEDS = CASE_SEEDS.replace("aisoc_cases", "investigation_cases").replace("case_alert_scopes", "investigation_exclusions")


async def create_session(scope, case_scope, limits, state):
    from app.api.investigation_run_store import durable_attempt
    from app.coordinator.intents import partial_history
    from app.investigator.ledger import get_pool

    attempt = durable_attempt.get()
    scoped = attempt is not None
    async with asyncio.timeout(10):
        pool = attempt[0] if scoped else await get_pool()
    if pool is None:
        raise ConnectionError("investigation database unavailable")
    case_total = case_eligible = None
    case_bindings = []
    case_revision_counts = None
    async with asyncio.timeout(10), pool.acquire() as conn, conn.transaction():
        await conn.execute("SELECT set_config('app.current_tenant_id', $1, true)", str(scope[0]))
        if case_scope:
            rows = await conn.fetch(SCOPED_SEEDS if scoped else CASE_SEEDS, *scope, limits.max_case_seeds)
            case_total, case_eligible = rows[0]["total"], rows[0]["eligible"]
            if not rows[0]["owned"]:
                return None
        else:
            rows = await conn.fetch(
                """SELECT a.id,a.connector_id,a.connector_type,a.severity,a.event_time,
                    EXISTS (SELECT 1 FROM tkg_alert_deliveries d WHERE d.tenant_id=$1 AND d.alert_row_id=a.id
                            AND d.state='pending_materialization') AS pending
                    FROM alerts a WHERE a.tenant_id=$1 AND a.id=$2""",
                *scope,
            )
            if not rows:
                return None
        roots = {f"seed-{index}": row for index, row in enumerate((r for r in rows if r["id"]), 1)}
        seeds = {key: (row["id"], row["connector_id"]) for key, row in roots.items()}
        metadata = {key: {
            "severity": row["severity"], "source": row["connector_type"],
            "observed": row["event_time"].isoformat() if row["event_time"] else None, "pending": row["pending"],
        } for key, row in roots.items()}
        if case_scope and limits.derived_context_enabled:
            revisions = await conn.fetch("SELECT binding_id,state FROM investigation_case_coverage($1,$2)" if scoped else
                "SELECT binding_id,state FROM tkg_case_delivery_coverage($1,$2)", *scope)
            case_revision_counts = {}
            for revision in revisions:
                status = revision["state"]
                case_revision_counts[status] = case_revision_counts.get(status, 0) + 1
                if status == "complete_bound_revision":
                    case_bindings.append(revision["binding_id"])
        binding_rows = []
        if seeds or case_bindings:
            connector_ids = sorted({connector for _, connector in seeds.values() if connector})
            binding_rows = await conn.fetch(
                """SELECT *,count(*) OVER () AS active_count FROM workspace_tkg_bindings WHERE tenant_id=$1 AND enabled
                ORDER BY id=ANY($4::uuid[]) DESC,coalesce(connector_id=ANY($2::uuid[]),false) DESC,kb_id,id LIMIT $3""",
                scope[0], connector_ids, limits.max_bindings, case_bindings,
            )
    omitted_bindings = binding_rows[0]["active_count"] - len(binding_rows) if binding_rows else 0
    bindings = [Binding.from_row(row, scope[0]) for row in binding_rows]
    alert_id, connector = next(iter(seeds.values()), (None, None))
    anchor = None
    if partial_history.get():
        anchor = history_search_anchor(state)
        bindings = [b for b in bindings if b.connector_id == connector and b.source_system == "splunk"]
        if case_scope or not connector or not anchor or len(bindings) != 1:
            return None
        metadata["seed-1"]["pending"] = True
    return Session(pool, None, scope[0], alert_id, connector, bindings, limits, pending_anchor=anchor, scoped=scoped,
                   seeds=seeds, case_total=case_total, case_eligible=case_eligible, seed_metadata=metadata,
                   omitted_bindings=omitted_bindings, investigation_id=str(state.run_id),
                   case_identity=scope[1] if case_scope else None,
                   case_revision_counts=case_revision_counts,
                   case_bindings={binding.id for binding in bindings if binding.id in case_bindings})


async def assess_with_history(state, assess):
    case_scope = case_grant.get()
    scope = case_scope or grant.get()
    if not scope or str(scope[0]) != state.tenant_id:
        return await assess(state)
    try:
        limits = Limits()
    except ValueError:
        state.recon.history.update(status="invalid_configuration", historical_status="invalid_configuration")
        return await assess(state)
    if not limits.enabled:
        return await assess(state)
    if not protected(scope[0]):
        state.recon.history.update(status="privacy_unavailable", historical_status="privacy_unavailable")
        return {"summary": "Historical Recon requires a protected workspace context."}
    try:
        session = await create_session(scope, case_scope, limits, state)
        tls = tls_context()
    except (asyncpg.PostgresError, BindingError, OSError, TimeoutError) as exc:
        logger.warning("tkg.recon.initialization_unavailable", error_type=type(exc).__name__)
        state.recon.history.update(status="initialization_unavailable", historical_status="unavailable")
        return await assess(state)
    if session is None:
        state.recon.history.update(status="unauthorized_scope", historical_status="unauthorized_scope")
        return await assess(state)
    from app.runtime.catalog import build_tool_registry

    async with httpx.AsyncClient(
        trust_env=False, timeout=httpx.Timeout(limits.search_timeout_seconds, connect=5), verify=tls,
    ) as http:
        session.http = http
        return await reason(state, session, build_tool_registry(), assess)
