"""Bounded intent worker in the Agents lifespan. Reuse its DLP, clients and stage limits."""

import asyncio
import json
import os

import structlog
from prometheus_client import Counter, Histogram

from app.investigator.orchestrator import _tracker
from app.core.investigation_settings import investigation_settings
from app.integrations.tkg import recon
from app.integrations.tkg.tools import Limits, case_grant, grant
from app.investigator import InvestigatorOrchestrator, ledger
from app.investigator.state import InvestigatorState, StepKind
from app.privacy.context import async_privacy_context, privacy_enabled, privacy_required
from app.runtime.engine.dispatch import current as current_execution

from . import queue
from .intents import Denied, Policy, digest, partial_history
from .readiness import decide, observe, subjects

log = structlog.get_logger()
observations = Counter("aisoc_intent_readiness", "Readiness decisions", ["coverage", "decision"])
seconds = Histogram("aisoc_intent_check_seconds", "Readiness observation time")


async def snapshot(pool, row):
    async with pool.acquire() as c, c.transaction():
        return await subjects(c, row)


async def previous_claims(row):
    pool = await ledger.coordinator_pool()
    if not pool:
        raise Denied
    async with pool.acquire() as c, c.transaction():
        await queue.scope(c, row["tenant_id"])
        parent = await c.fetchrow(
            """
            SELECT (SELECT e.payload->'tkg_history_v1'->'history'->'claims'
              FROM investigation_events e WHERE e.tenant_id=i.tenant_id AND e.run_id=i.id
              AND e.payload->'tkg_history_v1'->>'resource_id'=i.subject_id::text
              AND e.payload->'tkg_history_v1'->>'resource_kind'=i.subject_kind
              AND e.kind='recon' ORDER BY e.seq DESC LIMIT 1) AS claims
            FROM investigation_intents i WHERE i.tenant_id=$1 AND i.id=$2
              AND i.subject_kind=$3 AND i.subject_id=$4 AND i.authority_digest=$5
              AND i.parent_id IS NULL AND i.execution='completed' AND i.revision=$6""",
            row["tenant_id"],
            row["parent_id"],
            row["subject_kind"],
            row["subject_id"],
            row["authority_digest"],
            row["revision"],
        )
        if not parent:
            raise Denied
        return json.loads(parent["claims"] or "[]")[:8]


class IncompleteAnalysis(ValueError):
    """A partial report cannot be published or automatically replayed."""


async def followup(state, parent_id=None, previous=()):
    from app.integrations.tkg.tools import active
    from app.investigator.recon_agent import _llm_recon

    async def assessment(current):
        # Never fall back to an unbudgeted model call when history is unavailable.
        if not active.get():
            raise Denied
        return await _llm_recon(current)

    async with _tracker(state.run_id, state.tenant_id) as tracker:
        answer = await recon.assess_with_history(state, assessment)
        state.cost_summary = tracker.summary()
    history = state.recon.history
    if history.get("assessment_status") in {"invalid_output", "heuristic_fallback", "failed", "truncated", "not_started"}:
        raise IncompleteAnalysis("degraded_investigation")
    from app.integrations.tkg.analyst import history_for_ledger

    refs = [ref for ref in history.get("citations", []) if ref in history.get("citation_evidence", {})][:30]
    if not refs:
        raise ValueError("no verified followup evidence")
    claims = recon.validate_historical_claims(answer.get("historical_claims"), history)
    prior = {item["claim"].casefold(): set(item["citations"]) for item in previous}
    known = set().union(*prior.values())
    claims = [item for item in claims if set(item["citations"]) <= set(refs) and set(item["citations"]) - known]
    history["historical_claims"] = claims
    state.log(StepKind.RECON, "ReconAgent", "Reassessed historical evidence", tkg_history_v1=history_for_ledger(state))
    lines = ["# Historical reassessment", "Read-only addendum. Original verdict and confidence unchanged. No response was executed."]
    if parent_id:
        lines.append(f"Original investigation `{parent_id}`.")
    lines.append(f"Compared with {len(previous)} prior cited findings. Analyst review required.")
    if not claims:
        lines.append("No new supported conclusion.")
    for claim in claims:
        change = "Additional support" if claim["claim"].casefold() in prior else "New finding"
        lines.append(f"- {change} — {claim['claim']} (" + ", ".join(claim["citations"]) + ")")
    lines.extend(["", "## Verified references", *refs])
    state.report_md = "\n".join(lines)
    state.log(StepKind.REPORT, "Coordinator", "Read-only reassessment")
    state.status = "completed"
    return state


async def investigate(row, title, raw, coverage):
    tenant, subject = row["tenant_id"], row["subject_id"]
    workspace = str(tenant)
    is_case = row["subject_kind"] == "case"
    allowed = coverage.state in ("ready", "not_required")
    # Only an independently anchored Alert can use candidate-only Search.
    candidate_only = not is_case and coverage.state == "pending"
    granted = (tenant, subject) if allowed or candidate_only else None
    partial = partial_history.set(not allowed)
    token = grant.set(None if is_case else granted)
    case_token = case_grant.set(granted if is_case else None)
    try:
        async with async_privacy_context(workspace):
            if not recon.protected(tenant):
                raise Denied
            args = {
                "run_id": row["id"],
                "case_id": raw.get("case_id", str(subject)),
                "tenant_id": workspace,
                "raw_alert": raw,
                "alert_summary": title,
            }
            if row["parent_id"]:
                result = await followup(InvestigatorState(**args), row["parent_id"], await previous_claims(row))
            else:
                result = await InvestigatorOrchestrator().run(**args, coordinated=True)
            if result.error or result.status != "completed" or not result.report_md:
                categories = {"degraded_investigation", "incomplete_evidence", "context_bundle_unavailable"}
                raise IncompleteAnalysis(result.error if result.error in categories else "incomplete_analysis")
            return result
    finally:
        partial_history.reset(partial)
        grant.reset(token)
        case_grant.reset(case_token)


def checkpoint(row, title, raw, coverage, policy):
    # A ready record survives process restarts. An intervening claim invalidates it.
    generation = row["generation"] - int(row["executor"])
    return digest(
        [
            "investigator-v1.1",
            "readiness-v1",
            Limits().profile,
            row["tenant_id"],
            row["subject_kind"],
            row["subject_id"],
            row["id"],
            row["revision"],
            row["authority_digest"],
            generation,
            row["wake"],
            title,
            raw,
            policy.knowledge_gate_enabled,
            coverage.state,
            coverage.fingerprint,
            coverage.semantic,
        ]
    )


async def execute(pool, row, coverage, policy, title, raw):
    from app.api import investigation_run_store as cache
    from app.api.alert_investigate import _map_actions, _map_recommendations

    try:
        async with asyncio.timeout(investigation_settings().redis_timeout_seconds):
            await cache.put_run(
                cache.progress_key(row["id"], row["generation"]),
                {
                    "_tenant_owner": str(row["tenant_id"]),
                    "status": "running",
                    "stage": "queued",
                    "generation": row["generation"],
                    "run_id": str(row["id"]),
                    "case_id": raw.get("case_id", str(row["subject_id"])),
                },
            )
    except Exception as exc:
        log.warning("intent.progress_unavailable", error_type=type(exc).__name__)
    if not await queue.renew(pool, row, policy):
        return
    from app.runtime.engine.operational import workflow_uncertainty

    uncertain = {}
    marker = workflow_uncertainty.set(uncertain)
    sink = cache.durable_attempt.set((pool, row))
    attempt = cache.presentation_attempt.set((str(row["id"]), row["generation"]))
    try:
        result = await investigate(row, title, raw, coverage)
        # An agent may catch a transport failure and return a fallback. An
        # uncertain admitted attempt cannot authorize durable publication.
        execution = current_execution.get()
        if (execution is not None and execution.uncertain) or uncertain.get("uncertain"):
            raise IncompleteAnalysis("unknown_completion")
    except Exception:
        if uncertain.get("uncertain"):
            raise IncompleteAnalysis("unknown_completion") from None
        raise
    finally:
        workflow_uncertainty.reset(marker)
        cache.presentation_attempt.reset(attempt)
        cache.durable_attempt.reset(sink)
    responder = result.responder.model_dump(mode="json") if result.responder and not row["parent_id"] else {}
    result.log(
        StepKind.TOOL_CALL,
        "Coordinator",
        "Knowledge coverage at dispatch",
        **{
            "coverage": coverage.state,
            "semantic_index_observations": list(coverage.semantic),
            "recommendations": _map_recommendations(responder),
            "actions": [action.model_dump() for action in _map_actions(responder)],
            "usage": {
                key: result.cost_summary.get(key)
                for key in ("call_count", "calls_without_reported_tokens", "calls_without_priceable_usage")
            },
            "context_digest": coverage.fingerprint,
            "observed_at": row["observed_at"].isoformat(),
            "parent": str(row["parent_id"]) if row["parent_id"] else None,
            "roots": [{"binding": str(b), "receipt": str(r), "version": v, "entity": str(e)} for b, r, v, e in coverage.roots],
        },
    )
    if await queue.publish(pool, row, result, coverage, policy):
        await notify(row, "completed")


async def notify(row, status):
    from app.api.investigate import _emit_event

    try:
        await _emit_event(
            str(row["id"]),
            str(row["tenant_id"]),
            {"kind": status, "generation": row["generation"], "agent": "orchestrator", "summary": "Investigation " + status, "data": {"status": status}},
        )
    except Exception as exc:
        log.warning("intent.notification_unavailable", error_type=type(exc).__name__)


async def process(pool, row, policy):
    policy = policy.effective(row["tenant_id"], existing=True)
    if not policy.coordinator_enabled:
        return
    knowledge = row["knowledge"]
    try:
        if row["too_late"] or row["failures"] >= policy.attempt_limit or row["attempts"] >= policy.attempt_limit:
            await queue.release(pool, row, "failed", knowledge, "budget_exhausted", policy)
            return
        if row["parent_id"] and not policy.reassessment_enabled:
            await queue.release(pool, row, "cancelled", knowledge, "followup_disabled", policy)
            return
        if not row["actor_id"] and os.getenv("AISOC_AGENT_ESCALATE_TO_GRAPH", "1").strip().lower() in {"0", "false", "no", "off"}:
            raise Denied
        title, raw, bindings = await snapshot(pool, row)
        with seconds.time():
            coverage = await observe(pool, row, bindings, policy)
        knowledge = coverage.state
        action = decide(coverage, row["expired"], bool(row["parent_id"]))
        observations.labels(knowledge, action).inc()
        if action != "running":
            await queue.release(pool, row, action, knowledge, knowledge, policy)
            return
        proof = checkpoint(row, title, raw, coverage, policy)
        if not row["executor"]:
            if not await queue.admit(pool, row, coverage, proof):
                await queue.release(pool, row, "waiting", knowledge, "dependency_changed", policy)
            return
        if proof != row["checkpoint_digest"] or coverage.fingerprint != row["context_digest"] or knowledge != row["knowledge"]:
            await queue.release(pool, row, "waiting", knowledge, "revision_changed", policy)
            return
        budget = investigation_settings().deadline_seconds
        if row["parent_id"]:
            budget = min(budget, policy.reassessment_seconds)
        running = await queue.dispatch(pool, row, coverage, budget)
        if not running:
            await queue.release(pool, row, "retry_pending", knowledge, "dependency_changed", policy)
            return
        row = running
        if row["remaining"] <= 0:
            await queue.release(pool, row, "failed", knowledge, "execution_deadline", policy)
            return
        async with asyncio.timeout(row["remaining"]):
            task = asyncio.create_task(execute(pool, row, coverage, policy, title, raw))
            try:
                while not task.done():
                    done, _ = await asyncio.wait([task], timeout=policy.heartbeat_seconds)
                    if not done and not await queue.renew(pool, row, policy):
                        return
                await task
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
    except Denied:
        await queue.release(pool, row, "failed", "unauthorized", "authority_revoked", policy)
    except Exception as exc:
        log.warning("intent.processing_failed", error_type=type(exc).__name__)
        execution = current_execution.get()
        if execution is not None and execution.uncertain:
            await queue.release(pool, row, "failed", knowledge, "unknown_completion", policy)
            return
        if isinstance(exc, IncompleteAnalysis):
            await queue.release(pool, row, "failed", knowledge, str(exc), policy)
            return
        retry = row["failures"] + 1 < policy.attempt_limit and row["attempts"] < policy.attempt_limit and not isinstance(exc, TimeoutError)
        await queue.release(pool, row, "retry_pending" if retry else "failed", knowledge, "analysis_unacknowledged", policy)


async def loop(pool, policy, executor):
    while True:
        try:
            row = await queue.claim(pool, policy, executor=executor)
            if row:
                await process(pool, row, policy)
                continue
        except Exception as exc:
            log.error("intent.scan_failure", error_type=type(exc).__name__)
        await asyncio.sleep(policy.scan_seconds)


async def start():
    policy = Policy()
    if not policy.coordinator_enabled:
        return []
    from app.api.investigate import is_router_investigate_enabled

    if is_router_investigate_enabled():
        raise ValueError("Select one investigation orchestrator")
    if not privacy_enabled() or not privacy_required() or (policy.knowledge_gate_enabled and not Limits().enabled):
        raise ValueError("Coordinator requires enforced privacy and a configured history reader when gated")
    if os.getenv("AISOC_AGENTS_ALLOW_UNSIGNED_TENANT_HEADER", "").strip().lower() in {"1", "true", "yes", "on"}:
        raise ValueError("Unsigned tenant headers cannot authorize coordinated runs")
    if len(os.getenv("AISOC_AGENTS_TENANT_SIGNING_KEY", "").encode()) < 32:
        raise ValueError("Coordinator requires signed scope")
    pool = await ledger.open_coordinator_pool()
    if pool is None or not await pool.fetchval("""SELECT
         has_function_privilege('public.investigation_pick(uuid[],boolean,integer,integer)', 'EXECUTE')
         AND has_table_privilege('investigation_intents','SELECT')
         AND has_table_privilege('investigation_members','SELECT')
         AND NOT has_column_privilege('tkg_alert_deliveries','payload','SELECT')
         AND NOT has_column_privilege('connectors','auth_config','SELECT')
         AND NOT has_column_privilege('tenant_llm_credentials','api_key_vault','SELECT')
         AND NOT has_column_privilege('tkg_knowledge_deliveries','snapshot','SELECT,INSERT')
         AND NOT has_table_privilege('investigation_events','UPDATE,DELETE,TRUNCATE')
         AND has_table_privilege('investigation_intents','INSERT')
         AND has_column_privilege('investigation_intents','checkpoint_digest','UPDATE')
         AND has_column_privilege('investigation_intents','execution','UPDATE')
         AND has_column_privilege('investigation_intents','case_roots','UPDATE')
         AND NOT has_column_privilege('investigation_intents','actor_id','UPDATE')
         AND NOT EXISTS (SELECT FROM pg_roles WHERE rolname=current_user AND
                          (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication))
         AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member=current_user::regrole)
         AND NOT EXISTS (SELECT FROM pg_database WHERE datname=current_database() AND datdba=current_user::regrole)
         AND NOT EXISTS (SELECT FROM pg_class WHERE relnamespace='public'::regnamespace AND relowner=current_user::regrole)"""):
        raise ValueError("Coordinator requires migrations 106–111 and writer grants")
    return [
        asyncio.create_task(loop(pool, policy, executor))
        for executor, count in ((False, policy.evaluators), (True, policy.workers))
        for _ in range(count)
    ]
