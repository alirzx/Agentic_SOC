"""
InvestigatorOrchestrator — LangGraph state-machine wiring all Pillar-1 agents.

Graph topology:
  START → recon → siem_investigate → forensic → responder → report_writer → END

The state dict is threaded through every node unchanged apart from the
node's own additions. An error in any node marks the state as "failed"
and short-circuits to END.
"""

from __future__ import annotations

import asyncio
import contextlib
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

import structlog
from langgraph.graph import END, START, StateGraph
from opentelemetry import trace

from app.core.cost_telemetry import CostTracker
from app.core.workflow_budget import WorkflowBudget
from app.core.investigation_settings import investigation_settings
from app.privacy.context import PrivacyConfigurationError, async_privacy_context
from app.privacy.tenant import resolve_tenant_for_llm

from . import ledger
from .bundle_prompt import prefetch_context_bundle_dict
from .forensic_agent import run_forensic
from .recon_agent import run_recon
from .report_writer_agent import run_report_writer
from .responder_agent import run_responder
from .siem_agent import run_siem_investigate
from .state import InvestigatorState, StepKind

logger = structlog.get_logger()

try:
    from app.core.telemetry import get_tracer as _get_tracer

    _tracer = _get_tracer("aisoc.investigator")
except Exception:
    _tracer = trace.get_tracer("aisoc.investigator")


# ---------------------------------------------------------------------------
# Error-wrapper: catches exceptions in any node and marks state as failed
# ---------------------------------------------------------------------------


def _tracker(run_id, tenant):
    limits = investigation_settings()
    budget = WorkflowBudget(limits.workflow_tokens, limits.workflow_calls, limits.finalization_tokens) if limits.workflow_tokens else None
    return CostTracker(run_id=str(run_id), tenant_id=str(tenant), budget=budget)


async def _publish_stage(state_dict: dict[str, Any], stage: str) -> None:
    """Best-effort mid-run progress for Alert Detail pollers."""
    run_id = state_dict.get("run_id")
    if run_id is None:
        return
    try:
        from app.api import investigation_run_store as run_store

        async with asyncio.timeout(investigation_settings().redis_timeout_seconds):
            await run_store.advance_stage(str(run_id), state_dict["tenant_id"], stage)
    except Exception as exc:  # noqa: BLE001 — never fail the graph for poll UX
        logger.debug("investigation.stage_publish_failed", stage=stage, error_type=type(exc).__name__)


_active_runs: dict[str, int] = {}


@contextlib.contextmanager
def _workspace_slot(workspace: str):
    active = _active_runs.get(workspace, 0)
    if active >= investigation_settings().concurrent_runs_per_workspace:
        raise RuntimeError("workspace_investigation_capacity")
    _active_runs[workspace] = active + 1
    try:
        yield
    finally:
        remaining = _active_runs[workspace] - 1
        if remaining:
            _active_runs[workspace] = remaining
        else:
            del _active_runs[workspace]


async def _bounded_graph_events(events, deadline):
    async with contextlib.aclosing(events):
        while True:
            try:
                async with asyncio.timeout_at(deadline):
                    event = await anext(events)
            except StopAsyncIteration:
                return
            yield event


async def _activity(state, stage, event):
    from app.api.investigation_run_store import record_activity
    await record_activity(state.get("run_id"), state.get("tenant_id"), stage, event)


def _safe_node(fn, stage, timeout_field):
    """Wrap an async node so exceptions are captured in state instead of crashing the graph.
    Also emits an OpenTelemetry span per node execution."""
    import functools

    @functools.wraps(fn)
    async def wrapper(state_dict: dict[str, Any]) -> dict[str, Any]:
        span_name = f"investigator.{fn.__name__}"
        with _tracer.start_as_current_span(span_name) as span:
            case_id = state_dict.get("case_id", "unknown")
            span.set_attribute("case.id", case_id)
            span.set_attribute("agent.name", fn.__name__)
            span.set_attribute("agent.stage", stage)
            await _publish_stage(state_dict, stage)
            await _activity(state_dict, stage, "stage_started")
            try:
                from app.runtime.engine.operational import workflow_id, workflow_uncertainty
                marker = workflow_uncertainty.set(workflow_uncertainty.get() if workflow_uncertainty.get() is not None else {})
                token = workflow_id.set(uuid.UUID(str(state_dict["run_id"])) if state_dict.get("run_id") else None)
                try:
                    async with asyncio.timeout(getattr(investigation_settings(), timeout_field)):
                        result = await fn(state_dict)
                        if workflow_uncertainty.get().get("uncertain"):
                            raise RuntimeError("unknown_completion")
                finally:
                    workflow_id.reset(token)
                    workflow_uncertainty.reset(marker)
                added = result.get("audit_log", [])[len(state_dict.get("audit_log", [])):]
                degraded = any(entry.get("kind") == StepKind.ERROR for entry in added)
                span.set_attribute("agent.status", "degraded" if degraded else result.get("status", "unknown"))
                produced_report = bool(result.get("report_md")) and any(e.get("kind") == StepKind.REPORT for e in added)
                failed = degraded or (result.get("status") == "failed" and not produced_report)
                await _activity(state_dict, stage, "stage_failed" if failed else "stage_completed")
                return result
            except Exception as exc:  # noqa: BLE001
                category = "stage_deadline" if isinstance(exc, TimeoutError) else "stage_failure"
                span.set_status(trace.StatusCode.ERROR, category)
                state = InvestigatorState.from_dict(state_dict)
                await _activity(state_dict, stage, "stage_failed")
                state.status = "failed"
                state.error = category
                state.completed_at = datetime.now(UTC)
                state.log(StepKind.ERROR, fn.__name__, category)
                logger.error(
                    "investigation.stage_failed",
                    agent=fn.__name__,
                    error_type=type(exc).__name__,
                )
                return state.to_dict()

    return wrapper


# ---------------------------------------------------------------------------
# Guard: skip remaining nodes if state is already failed/completed
# ---------------------------------------------------------------------------


async def _guard(state_dict: dict[str, Any]) -> str:
    """Conditional edge: 'continue' or 'end'."""
    status = state_dict.get("status", "")
    if status in ("failed", "completed", "cancelled"):
        return "end"
    return "continue"


# ---------------------------------------------------------------------------
# Build the compiled graph (cached on first call)
# ---------------------------------------------------------------------------

_GRAPH: Any = None


def _build_graph():
    global _GRAPH
    if _GRAPH is not None:
        return _GRAPH

    builder = StateGraph(dict)

    builder.add_node("recon", _safe_node(run_recon, "recon", "recon_seconds"))
    builder.add_node("siem_investigate", _safe_node(run_siem_investigate, "siem_investigate", "siem_seconds"))
    builder.add_node("forensic", _safe_node(run_forensic, "forensic", "forensic_seconds"))
    builder.add_node("responder", _safe_node(run_responder, "responder", "responder_seconds"))
    builder.add_node("report_writer", _safe_node(run_report_writer, "report", "report_writer_seconds"))

    builder.add_edge(START, "recon")

    for src, dst in [
        ("recon", "siem_investigate"),
        ("siem_investigate", "forensic"),
        ("forensic", "responder"),
        ("responder", "report_writer"),
    ]:
        builder.add_conditional_edges(
            src,
            _guard,
            {"continue": dst, "end": END},
        )

    builder.add_edge("report_writer", END)

    _GRAPH = builder.compile()
    return _GRAPH


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


class InvestigatorOrchestrator:
    """High-level wrapper around the compiled LangGraph."""

    def __init__(self) -> None:
        self._graph = _build_graph()

    async def run(
        self,
        case_id: str,
        alert_summary: str,
        raw_alert: dict[str, Any] | None = None,
        tenant_id: str = "default",
        run_id: uuid.UUID | None = None,
        *, coordinated: bool = False,
    ) -> InvestigatorState:
        """Execute the full investigation pipeline and return the final state.

        Persists the run + every audit-log entry to the ledger if a database
        is configured. ``run_id`` may be passed in by the caller (e.g. the
        WebSocket emitter that already has the id), otherwise a new one is
        generated here.
        """
        privacy_tenant: str | None
        try:
            tenant_id = await resolve_tenant_for_llm(tenant_id, allow_default=True)
            privacy_tenant = tenant_id
        except PrivacyConfigurationError as exc:
            # The agent nodes retain their deterministic fallbacks. Running
            # without a bound session makes every safe LLM wrapper fail before
            # provider egress while allowing those fallbacks to complete.
            privacy_tenant = None
            logger.warning("investigation.tenant_unresolved", error=str(exc))
        with _tracer.start_as_current_span("investigator.run") as span:
            span.set_attribute("case.id", case_id)
            span.set_attribute("tenant.id", tenant_id)
            bundle = await prefetch_context_bundle_dict(
                case_id=case_id,
                tenant_id=tenant_id,
                alert_summary=alert_summary,
                raw_alert=raw_alert or {},
            )
            # Prefer the caller-supplied poll/ledger id so mid-run stage
            # updates and Alert Detail GET /investigations/{id} share one key.
            run_uuid = run_id or uuid.uuid4()
            initial = InvestigatorState(
                run_id=run_uuid,
                case_id=case_id,
                alert_summary=alert_summary,
                raw_alert=raw_alert or {},
                tenant_id=tenant_id,
                context_bundle=bundle,
            )
            if not bundle:
                initial.error = "context_bundle_unavailable"

            # The coordinator publishes all results with the live lease after inference.
            tenant_uuid = None if coordinated else await ledger.start_run(
                run_id=run_uuid,
                case_id=case_id,
                tenant_ref=tenant_id,
                alert_summary=alert_summary,
                raw_alert=raw_alert,
            )

            logger.info("investigation.start", case_id=case_id, run_id=str(run_uuid))
            scope = async_privacy_context(privacy_tenant) if privacy_tenant is not None else contextlib.nullcontext()
            tracker = _tracker(run_uuid, tenant_uuid or tenant_id)
            try:
                async with scope:
                    async with tracker:
                        with _workspace_slot(tenant_id):
                            async with asyncio.timeout(investigation_settings().deadline_seconds):
                                result = await self._graph.ainvoke(initial.to_dict())
                        final = InvestigatorState.from_dict(result)
                        # Stash cost summary so the API/UI can surface it.
                        final.cost_summary = tracker.summary()

                # Persist the full audit log post-hoc (one shot, no streaming)
                if tenant_uuid is not None:
                    report_event_id = None
                    for seq, entry in enumerate(final.audit_log):
                        kind_val = entry.kind.value if hasattr(entry.kind, "value") else str(entry.kind)
                        event_id = await ledger.record_event(
                            run_id=run_uuid,
                            tenant_id=tenant_uuid,
                            seq=seq,
                            kind=kind_val,
                            agent=entry.agent,
                            summary=entry.summary,
                            payload=entry.metadata,
                            input_hash=entry.input_hash,
                            output_hash=entry.output_hash,
                            duration_ms=int(entry.duration_ms),
                            timestamp=entry.timestamp,
                        )
                        if kind_val == "report" and event_id is not None:
                            report_event_id = event_id

                    # Stash the final report as an artifact for replay/audit,
                    # linked to the REPORT ledger step so explain UI can resolve it.
                    if final.report_md:
                        await ledger.record_artifact(
                            run_id=run_uuid,
                            tenant_id=tenant_uuid,
                            kind="report_md",
                            content=final.report_md,
                            event_id=report_event_id,
                        )
                    if final.report_md_fa:
                        await ledger.record_artifact(
                            run_id=run_uuid,
                            tenant_id=tenant_uuid,
                            kind="report_md_fa",
                            content=final.report_md_fa,
                            event_id=report_event_id,
                        )

                    await ledger.complete_run(
                        run_id=run_uuid,
                        tenant_id=tenant_uuid,
                        status=final.status,
                        error=final.error,
                        iterations=final.iteration,
                        **tracker.ledger_usage(),
                    )

            except (Exception, asyncio.CancelledError) as exc:
                if tenant_uuid is not None:
                    await ledger.complete_run(run_id=run_uuid, tenant_id=tenant_uuid,
                                              status="cancelled" if isinstance(exc, asyncio.CancelledError) else "failed",
                                              error=type(exc).__name__, **tracker.ledger_usage())
                raise

            span.set_attribute("investigation.status", final.status)
            span.set_attribute("investigation.iterations", final.iteration)
            span.set_attribute("investigation.run_id", str(run_uuid))
            if final.cost_summary:
                span.set_attribute("investigation.cost_usd", final.cost_summary.get("total_cost_usd", 0.0))
                span.set_attribute("investigation.tokens_total", final.cost_summary.get("total_tokens", 0))
            logger.info(
                "investigation.end",
                case_id=case_id,
                run_id=str(run_uuid),
                status=final.status,
                iterations=final.iteration,
                cost_usd=final.cost_summary.get("total_cost_usd") if final.cost_summary else None,
            )
            return final

    async def stream(
        self,
        case_id: str,
        alert_summary: str,
        raw_alert: dict[str, Any] | None = None,
        tenant_id: str = "default",
        run_id: uuid.UUID | None = None,
    ) -> AsyncIterator[dict[str, Any]]:
        """Stream per-step state updates as typed events.

        Event types yielded:
          ``step``  - one per agent audit-log entry, in order, exactly once
          ``done``  - terminal event with the full final state
          ``error`` - terminal event if the graph raises

        Each event includes ``run_id`` so consumers can correlate the live
        WebSocket stream with the persisted ledger row.

        Implementation note
        -------------------
        LangGraph's ``astream`` yields the entire mutated state at every
        node transition, so naively iterating ``state.audit_log`` re-emits
        previously yielded entries. We track the last emitted seq per run
        and only forward new entries. This same monotonic seq becomes the
        primary sort key in the persisted ledger.
        """
        privacy_tenant: str | None
        try:
            tenant_id = await resolve_tenant_for_llm(tenant_id, allow_default=True)
            privacy_tenant = tenant_id
        except PrivacyConfigurationError as exc:
            privacy_tenant = None
            logger.warning("investigation.stream.tenant_unresolved", error=str(exc))
        bundle = await prefetch_context_bundle_dict(
            case_id=case_id,
            tenant_id=tenant_id,
            alert_summary=alert_summary,
            raw_alert=raw_alert or {},
        )
        run_uuid = run_id or uuid.uuid4()
        initial = InvestigatorState(
            run_id=run_uuid,
            case_id=case_id,
            alert_summary=alert_summary,
            raw_alert=raw_alert or {},
            tenant_id=tenant_id,
            context_bundle=bundle,
        )
        if not bundle:
            initial.error = "context_bundle_unavailable"

        tenant_uuid = await ledger.start_run(
            run_id=run_uuid,
            case_id=case_id,
            tenant_ref=tenant_id,
            alert_summary=alert_summary,
            raw_alert=raw_alert,
        )

        logger.info("investigation.stream.start", case_id=case_id, run_id=str(run_uuid))
        last_state: InvestigatorState | None = None
        finalized = False
        emitted_count = 0  # how many audit_log entries already streamed
        tracker = _tracker(run_uuid, tenant_uuid or tenant_id)
        try:
            await tracker.__aenter__()
            scope = async_privacy_context(privacy_tenant) if privacy_tenant is not None else contextlib.nullcontext()
            deadline = asyncio.get_running_loop().time() + investigation_settings().deadline_seconds
            with _workspace_slot(tenant_id):
                async with scope, contextlib.aclosing(
                    _bounded_graph_events(self._graph.astream(initial.to_dict()), deadline)
                ) as events:
                    async for event in events:
                        # event is {node_name: state_dict}
                        for node_name, state_dict in event.items():
                            state = InvestigatorState.from_dict(state_dict)
                            last_state = state
                            # Only emit audit-log entries we haven't seen yet
                            new_entries = state.audit_log[emitted_count:]
                            for offset, entry in enumerate(new_entries):
                                seq = emitted_count + offset
                                kind_val = entry.kind.value if hasattr(entry.kind, "value") else str(entry.kind)
                                ts_str = entry.timestamp.isoformat() if hasattr(entry.timestamp, "isoformat") else str(entry.timestamp)
                                # Persist before emitting so subscribers can deep-link
                                if tenant_uuid is not None:
                                    await ledger.record_event(
                                        run_id=run_uuid,
                                        tenant_id=tenant_uuid,
                                        seq=seq,
                                        kind=kind_val,
                                        agent=entry.agent,
                                        summary=entry.summary,
                                        payload=entry.metadata,
                                        input_hash=entry.input_hash,
                                        output_hash=entry.output_hash,
                                        duration_ms=int(entry.duration_ms),
                                        timestamp=entry.timestamp,
                                    )
                                yield {
                                    "type": "step",
                                    "kind": kind_val,
                                    "agent": entry.agent,
                                    "summary": entry.summary,
                                    "node": node_name,
                                    "case_id": case_id,
                                    "run_id": str(run_uuid),
                                    "seq": seq,
                                    "ts": ts_str,
                                }
                            emitted_count = len(state.audit_log)

            # Capture cost summary before emitting done so the UI sees it.
            cost_summary = tracker.summary()
            if last_state is not None:
                last_state.cost_summary = cost_summary

            # Emit the final "done" event with the complete state payload
            if last_state is not None:
                if tenant_uuid is not None and last_state.report_md:
                    report_event_id = None
                    for seq, entry in enumerate(last_state.audit_log):
                        kind_val = (
                            entry.kind.value if hasattr(entry.kind, "value") else str(entry.kind)
                        )
                        if kind_val == "report":
                            report_event_id = await ledger.find_event_id_by_seq(
                                run_id=run_uuid,
                                tenant_id=tenant_uuid,
                                seq=seq,
                            )
                            break
                    await ledger.record_artifact(
                        run_id=run_uuid,
                        tenant_id=tenant_uuid,
                        kind="report_md",
                        content=last_state.report_md,
                        event_id=report_event_id,
                    )
                    if last_state.report_md_fa:
                        await ledger.record_artifact(
                            run_id=run_uuid,
                            tenant_id=tenant_uuid,
                            kind="report_md_fa",
                            content=last_state.report_md_fa,
                            event_id=report_event_id,
                        )
                if tenant_uuid is not None:
                    await ledger.complete_run(
                        run_id=run_uuid,
                        tenant_id=tenant_uuid,
                        status=last_state.status,
                        error=last_state.error,
                        iterations=last_state.iteration,
                        **tracker.ledger_usage(),
                    )
                finalized = True
                yield {
                    "type": "done",
                    "case_id": case_id,
                    "run_id": str(run_uuid),
                    "state": {
                        "status": last_state.status,
                        "report_md": last_state.report_md,
                        "report_md_fa": last_state.report_md_fa,
                        "report_html": last_state.report_html,
                        "recon": last_state.recon.model_dump(mode="json"),
                        "forensic": last_state.forensic.model_dump(mode="json"),
                        "responder": last_state.responder.model_dump(mode="json"),
                        "started_at": last_state.started_at.isoformat(),
                        "completed_at": last_state.completed_at.isoformat() if last_state.completed_at else None,
                        "error": last_state.error,
                        "cost_summary": cost_summary,
                    },
                }
        except (asyncio.CancelledError, GeneratorExit):
            if tenant_uuid is not None and not finalized:
                await ledger.complete_run(run_id=run_uuid, tenant_id=tenant_uuid, status="cancelled",
                                          **tracker.ledger_usage())
            raise
        except Exception as exc:  # noqa: BLE001
            logger.error(
                "investigation.stream.error",
                case_id=case_id,
                run_id=str(run_uuid),
                error_type=type(exc).__name__,
            )
            if tenant_uuid is not None:
                await ledger.complete_run(
                    run_id=run_uuid,
                    tenant_id=tenant_uuid,
                    status="failed",
                    error=type(exc).__name__,
                    **tracker.ledger_usage(),
                )
            yield {
                "type": "error",
                "error": "workflow_deadline" if isinstance(exc, TimeoutError) else "workflow_failed",
                "case_id": case_id,
                "run_id": str(run_uuid),
            }
        finally:
            # Always flush + reset the tracker so the contextvar is cleared.
            try:
                await tracker.__aexit__(None, None, None)
            except Exception:  # noqa: BLE001
                logger.warning("cost_tracker.flush_failed", run_id=str(run_uuid))


async def run_investigation(
    case_id: str,
    alert_summary: str,
    raw_alert: dict[str, Any] | None = None,
    tenant_id: str = "default",
) -> InvestigatorState:
    """Convenience function — creates a one-shot orchestrator and runs it."""
    return await InvestigatorOrchestrator().run(
        case_id=case_id,
        alert_summary=alert_summary,
        raw_alert=raw_alert,
        tenant_id=tenant_id,
    )
