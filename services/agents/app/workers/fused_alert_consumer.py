"""Auto-triage every fused alert off the Kafka stream (Phase B1).

The reality audit's core autonomy gap: investigations were manual/API-only —
nothing consumed ``aisoc.alerts.fused`` to actually run the agent, so the
platform's headline claim (an agent that triages *every* alert, like a leading
AI-SOC) was not true out of the box. This worker closes that: it subscribes to
the fused-alert topic and runs auto-triage on each alert.

**Copilot / dry-run is the default.** Triage is *read-only*: the worker
classifies the alert (verdict + calibrated confidence), records the reasoning
to the Investigation Ledger, and stops. It NEVER executes a response action —
proposed actions carry ``requires_approval=True`` and are surfaced for a human
(or a tenant that has explicitly raised its L0-L4 autonomy tier — that wiring
is B2/C3). ``response_dispatched`` is therefore always ``False`` here.

Tier selection is cost- and determinism-aware, in this order (each degrades
safely to the deterministic tier, which needs no LLM key — the air-gapped /
no-key / CI default):

1. cost-governor ``DEDUPLICATED`` → reuse the cached verdict and skip the
   deep investigation (a flood of identical alerts costs one triage and one
   investigation, not N of each);
2. governor ``CIRCUIT_OPEN`` / ``AISOC_DETERMINISTIC`` / no LLM key →
   deterministic heuristic triage (``run_triage``);
3. otherwise → LLM auto-triage (``run_auto_triage``), falling back to
   deterministic triage if the LLM call fails.

Everything is fail-soft: a bad message is logged and skipped; a ledger/DB
outage degrades to "triage still runs, audit write is a no-op"; the Kafka loop
never dies on one poison alert.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import os
import uuid
from datetime import UTC, datetime
from typing import Any

import structlog

from app.agents.auto_triage_agent import run_auto_triage
from app.agents.dispositions import AUTO_CLOSEABLE_DISPOSITIONS, NEEDS_REVIEW, normalize_disposition
from app.agents.triage_agent import run_triage
from app.core.cost_governor import Decision, get_governor
from app.core.cost_telemetry import CostTracker
from app.core.outcome_identity import extract_outcome_discriminator
from app.funnel.stages import INVESTIGATING, passes_investigation_gate
from app.graph.runner import default_budget, run_escalation
from app.investigator import ledger as ledger_module
from app.llm.factory import llm_override
from app.memory.outcomes import AI, HUMAN, lookup_prior, record_outcome, should_auto_suppress
from app.memory.override_priors import lookup_human_override, should_suppress_from_override
from app.models.state import AgentStatus, InvestigationState
from app.privacy.context import PrivacyConfigurationError, async_privacy_context
from app.privacy.tenant import normalize_tenant_uuid, resolve_tenant_for_llm
from app.routing.model_router import is_deterministic_mode
from app.security.llm_resolver import resolve_llm_config
from app.workers import case_promoter
from app.workers.business_context import BusinessContextApplier

logger = structlog.get_logger()

_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "tryaisoc.com/agents/auto-triage")

# Idempotency key component (issue #571): the deterministic run_id is derived
# from (canonical alert id, workflow version), so a replayed fused message
# reuses the same run_id and cannot duplicate ledger runs/outcomes. Bump this
# when the triage workflow changes in a way that should re-run past alerts.
WORKFLOW_VERSION = "auto-triage-v1"

# Bounded retries before dead-lettering a poison alert (issue #571).
_MAX_ATTEMPTS = int(os.getenv("AISOC_AGENT_MAX_ATTEMPTS", "3"))
_RETRY_BACKOFF_S = float(os.getenv("AISOC_AGENT_RETRY_BACKOFF_S", "0.5"))

# Periodic funnel-savings summary (deduplicated vs. newly triaged). One log per
# interval, so the funnel's effect is measurable from the service log without a
# metrics backend; the same split is persisted per run (``investigation_runs``
# ``model_used = kafka:auto_triage:<tier>``) for the API/UI.
_SUMMARY_INTERVAL_S = int(os.getenv("AISOC_AGENT_METRICS_INTERVAL_SECONDS", "3600"))
_SUMMARY_COUNTERS = (
    "triaged",
    "llm",
    "deterministic",
    "deduplicated",
    "outcome_suppressed",
    "cases_promoted",
    "fp_tagged",
    "dead_lettered",
    "errors",
)

_METRICS = {
    "triaged": 0,
    "deduplicated": 0,
    "deterministic": 0,
    "llm": 0,
    "bc_suppressed": 0,
    "bc_mutated": 0,
    "needs_review_fallback": 0,
    "escalated": 0,
    "cases_promoted": 0,
    "fp_tagged": 0,
    "outcome_written": 0,
    "outcome_suppressed": 0,
    "persist_retries": 0,
    "dead_lettered": 0,
    "errors": 0,
}


def _escalation_enabled() -> bool:
    """Route non-auto-closed alerts through the full investigation graph
    (issue #569). On by default; set ``AISOC_AGENT_ESCALATE_TO_GRAPH=0`` to
    keep triage-only (e.g. in CI / low-resource deployments)."""
    return os.getenv("AISOC_AGENT_ESCALATE_TO_GRAPH", "1").strip().lower() not in {"0", "false", "no", "off"}


def _truthy(name: str, default: str = "1") -> bool:
    return os.getenv(name, default).strip().lower() not in {"0", "false", "no", "off"}


def _memory_suppression_enabled() -> bool:
    """Auto-suppress a repeat alert that matches a trusted prior benign/FP
    outcome (Wave 1). On by default; disable with AISOC_AGENT_MEMORY_SUPPRESSION=0."""
    return _truthy("AISOC_AGENT_MEMORY_SUPPRESSION")


def _memory_writeback_enabled() -> bool:
    """Write every durable triage outcome back as a per-signature prior (Wave 1)
    so autonomous closures compound. Disable with AISOC_AGENT_MEMORY_WRITEBACK=0."""
    return _truthy("AISOC_AGENT_MEMORY_WRITEBACK")


# Alert fields that identify *which* signal this is. Everything else on the
# raw alert is either per-row (``id``), per-firing (``source_event_ids``,
# timestamps, scores) or enrichment added at triage time (``asset_context``,
# ``unified_risk``) — none of it may participate in the dedup signature, or
# two firings of the same rule on the same host would never collapse.
_SIGNATURE_ENTITY_FIELDS = (
    "hostname",
    "username",
    "src_ip",
    "dst_ip",
    "domain",
    "file_hash",
    "url",
)


def funnel_savings_window(delta: dict[str, int]) -> dict[str, Any]:
    """Turn a counter delta into the funnel's per-interval savings summary.

    ``newly_triaged`` = fresh triages (LLM or deterministic heuristic);
    ``reused`` = alerts answered without a new LLM call (cost-governor cache
    hit, outcome-memory suppression, analyst override). ``dedup_rate`` is the
    share of everything the worker considered that it did NOT pay an LLM for.
    """
    window: dict[str, Any] = {key: int(delta.get(key, 0)) for key in _SUMMARY_COUNTERS}
    window["newly_triaged"] = window["llm"] + window["deterministic"]
    window["reused"] = window["deduplicated"] + window["outcome_suppressed"]
    considered = window["newly_triaged"] + window["reused"]
    window["dedup_rate"] = round(window["reused"] / considered, 4) if considered else 0.0
    window["llm_calls_saved"] = window["reused"]
    return window


def _norm_text(value: Any) -> str:
    return " ".join(str(value if value is not None else "").split()).lower()


def evidence_signature(state: InvestigationState) -> str:
    """Canonical, replay-stable evidence key for dedup + outcome memory.

    The cost-governor cache exists so a flood of identical alerts costs one
    triage, not N (the SOC funnel's promise). Hashing ``state.raw_alert``
    whole defeated that: it carries the per-row ``id`` (unique by
    construction), the vendor event ids of *this* firing, the full evidence
    blob and the enrichment added at triage time, so every alert mapped to a
    different fingerprint and every alert paid for its own LLM call.

    Hash only what decides the triage: rule title, severity, connector,
    primary entities and ATT&CK techniques.
    """
    raw = state.raw_alert or {}
    techniques = raw.get("mitre_techniques") or []
    if not isinstance(techniques, list):
        techniques = [techniques]
    title = raw.get("title") or str(state.alert_summary or "").split(" — ")[0]
    llm_payload = raw.get("llm_payload")
    if isinstance(llm_payload, str):
        try:
            llm_payload = json.loads(llm_payload)
        except (json.JSONDecodeError, TypeError, ValueError):
            llm_payload = None

    key = {
        "tenant_id": str(state.tenant_id),
        "title": _norm_text(title),
        "severity": _norm_text(raw.get("severity")),
        "connector_type": _norm_text(raw.get("connector_type")),
        "mitre_techniques": sorted({_norm_text(t).upper() for t in techniques if str(t).strip()}),
        "outcome": extract_outcome_discriminator(llm_payload),
        **{field: _norm_text(raw.get(field)) for field in _SIGNATURE_ENTITY_FIELDS},
    }
    return hashlib.sha256(json.dumps(key, sort_keys=True).encode()).hexdigest()


def _coerce_uuid(value: Any, *, fallback: str) -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError):
        return uuid.uuid5(_NAMESPACE, str(value or fallback))


def _rationale_of(state: InvestigationState) -> str:
    """Human-readable rationale for the verdict, for the ledger + alerts row."""
    if state.confidence_basis:
        return " · ".join(str(b) for b in state.confidence_basis)[:8000]
    if state.findings:
        return " · ".join(str(f) for f in state.findings)[:8000]
    return f"Auto-triage verdict={state.verdict} confidence={state.confidence:.2f}"


def build_state(
    message: dict[str, Any],
    *,
    canonical_tenant_id: str | uuid.UUID | None = None,
) -> InvestigationState | None:
    """Map an ``aisoc.alerts.fused`` message to a seeded InvestigationState."""
    if not isinstance(message, dict):
        return None
    alert = message.get("alert")
    if not isinstance(alert, dict):
        return None
    if canonical_tenant_id is not None:
        tenant = uuid.UUID(str(canonical_tenant_id))
    else:
        tenant = _coerce_uuid(message.get("tenant_id") or alert.get("tenant_id"), fallback="default")
    incident = _coerce_uuid(message.get("incident_id") or message.get("id") or alert.get("id"), fallback=str(tenant))
    # Canonical alert row id (issue #568): the fused envelope now carries the
    # durable alerts.id as `alert_row_id`, falling back to the (also canonical)
    # message id. This is what the verdict is persisted against.
    alert_row_id = str(message.get("alert_row_id") or message.get("id") or alert.get("id") or "")
    summary = str(alert.get("title") or "").strip()
    if message.get("narrative"):
        summary = f"{summary} — {message['narrative']}"[:1000] if summary else str(message["narrative"])[:1000]
    raw_alert = {
        "id": alert_row_id,
        # Rule/title text: the dedup signature and provenance read it directly
        # (``alert_summary`` may have the fusion narrative appended).
        "title": alert.get("title"),
        "rule_id": alert.get("rule_id"),
        "rule_name": alert.get("rule_name"),
        "severity": alert.get("severity"),
        "src_ip": alert.get("src_ip"),
        "dst_ip": alert.get("dst_ip"),
        "hostname": alert.get("hostname"),
        "username": alert.get("username"),
        "file_hash": alert.get("file_hash"),
        "domain": alert.get("domain"),
        "url": alert.get("url"),
        "mitre_techniques": alert.get("mitre_techniques", []),
        "risk_score": alert.get("risk_score", 0.0),
        "raw_event": alert.get("raw_event", {}),
        # Curated LLM evidence payload (fusion RawAlert.llm_payload → column).
        # Passed through so triage reads it directly instead of walking the
        # OCSF envelope (raw_event → raw_data → raw_event) on every alert.
        "llm_payload": alert.get("llm_payload"),
        "confidence": message.get("confidence_score"),
        "fusion_decision": message.get("fusion_decision"),
        # Connector provenance (issue #568) carried through the graph so the
        # investigation (e.g. the Splunk evidence tool, #570) can resolve the
        # originating connector instance.
        "connector_id": alert.get("connector_id"),
        "connector_type": alert.get("connector_type"),
        "source_event_ids": alert.get("source_event_ids", []),
    }
    # Deterministic, replay-stable run id (issue #571) — same alert + workflow
    # version ⇒ same run, so replays are idempotent in the ledger.
    run_id = uuid.uuid5(_NAMESPACE, f"{alert_row_id}:{WORKFLOW_VERSION}") if alert_row_id else uuid.uuid4()
    return InvestigationState(
        run_id=run_id,
        incident_id=incident,
        tenant_id=tenant,
        alert_summary=summary,
        raw_alert=raw_alert,
        status=AgentStatus.PENDING,
    )


class CanonicalTriagePending(RuntimeError):
    """The durable admission or run lock is temporarily unavailable."""


class FusedAlertTriageWorker:
    """Consumes ``aisoc.alerts.fused`` and auto-triages each alert (copilot)."""

    def __init__(
        self,
        *,
        bootstrap_servers: str,
        topic: str = "aisoc.alerts.fused",
        group_id: str = "aisoc-agents-triage",
        dlq_topic: str | None = None,
        max_attempts: int = _MAX_ATTEMPTS,
        business_context: BusinessContextApplier | None = None,
    ) -> None:
        self._bootstrap = bootstrap_servers
        self._topic = topic
        self._group_id = group_id
        self._dlq_topic = dlq_topic or os.getenv("KAFKA_TOPIC_ALERTS_FUSED_DLQ", f"{topic}.dlq")
        self._max_attempts = max(1, max_attempts)
        self._consumer: Any | None = None
        self._producer: Any | None = None  # lazily created for the DLQ
        self._summary_task: asyncio.Task | None = None
        self._running = False
        # Phase B4 — environment-specific noise reduction applied post-fusion →
        # pre-triage. None = disabled (no rules file / flag off).
        self._business_context = business_context

    async def start(self) -> None:
        from aiokafka import AIOKafkaConsumer, TopicPartition  # noqa: PLC0415 — optional dep, only at runtime

        reset = os.getenv("KAFKA_AUTO_OFFSET_RESET", "latest").strip().lower()
        if reset not in {"latest", "earliest", "none"}:
            raise ValueError("KAFKA_AUTO_OFFSET_RESET must be latest, earliest or none")

        consumer = AIOKafkaConsumer(
            self._topic,
            bootstrap_servers=self._bootstrap,
            group_id=self._group_id,
            auto_offset_reset=reset,
            # At-least-once: commit only after an alert is triaged, so a crash
            # mid-triage re-delivers the alert instead of dropping it.
            enable_auto_commit=False,
        )
        self._consumer = consumer
        try:
            await consumer.start()
            self._running = True
            self._summary_task = asyncio.create_task(self._report_funnel_savings())
            logger.info("auto_triage_worker.started", topic=self._topic, group=self._group_id)
            async for msg in consumer:
                if not self._running:
                    break
                # Commit ONLY after a durable outcome (verdict + ledger written)
                # or after the poison alert is dead-lettered — so a crash between
                # inference and persistence replays the alert instead of losing
                # it, and offsets advance only on durable completion (issue #571).
                try:
                    message = json.loads(msg.value)
                    if not isinstance(message, dict):
                        raise ValueError("invalid envelope")
                except (ValueError, TypeError, UnicodeError):
                    await self._send_to_dlq({"topic": msg.topic, "partition": msg.partition, "offset": msg.offset},
                                            attempts=1, stage="decode", error="invalid_envelope")
                else:
                    await self._process_with_retry(message)
                # Stop on commit or DLQ failure. Continuing could commit past this record.
                await consumer.commit({TopicPartition(msg.topic, msg.partition): msg.offset + 1})
        finally:
            await self.stop()

    async def supervise(self) -> None:
        """Rejoin the consumer group after a failed delivery or commit."""
        from aiokafka.errors import KafkaError

        delay = 1.0
        while True:
            try:
                await self.start()
            except (KafkaError, OSError, RuntimeError) as exc:
                logger.warning("auto_triage_worker.rejoining", error_type=type(exc).__name__, delay_seconds=delay)
            else:
                return
            await asyncio.sleep(delay)
            delay = min(30, delay * 2)

    async def _process_with_retry(self, message: Any) -> bool:
        """Triage one alert with bounded retries; dead-letter on exhaustion.

        Returns True on durable success, False if the message was dead-lettered.
        Either way the caller commits (a poison alert must not wedge the loop).
        """
        last_error: str = ""
        stage = "triage"
        for attempt in range(1, self._max_attempts + 1):
            try:
                await self.triage(message)
                return True
            except CanonicalTriagePending:
                raise
            except ledger_module.LedgerPersistError as exc:
                stage = "persist"
                last_error = type(exc).__name__
                _METRICS["persist_retries"] += 1
                logger.warning("auto_triage_worker.persist_retry", attempt=attempt, error_type=type(exc).__name__)
            except Exception as exc:  # noqa: BLE001 — retry, then dead-letter
                stage = "triage"
                last_error = type(exc).__name__
                logger.warning("auto_triage_worker.triage_retry", attempt=attempt, error_type=type(exc).__name__)
            if attempt < self._max_attempts:
                await asyncio.sleep(self._retry_backoff(attempt))
        _METRICS["errors"] += 1
        await self._send_to_dlq(message, attempts=self._max_attempts, stage=stage, error=last_error)
        return False

    def _retry_backoff(self, attempt: int) -> float:
        return _RETRY_BACKOFF_S * attempt

    async def _ensure_producer(self) -> Any | None:
        if self._producer is not None:
            return self._producer
        try:
            from aiokafka import AIOKafkaProducer  # noqa: PLC0415 — optional dep, runtime only

            self._producer = AIOKafkaProducer(
                bootstrap_servers=self._bootstrap,
                acks="all",
                value_serializer=lambda v: json.dumps(v).encode("utf-8"),
            )
            await self._producer.start()
            return self._producer
        except Exception as exc:  # noqa: BLE001
            logger.error("auto_triage_worker.dlq_producer_failed", error_type=type(exc).__name__)
            self._producer = None
            return None

    async def _send_to_dlq(self, message: Any, *, attempts: int, stage: str, error: str) -> None:
        """Publish a poison alert to the DLQ with alert id, attempts, and stage."""
        alert_id = ""
        if isinstance(message, dict):
            alert = message.get("alert") if isinstance(message.get("alert"), dict) else {}
            alert_id = str(message.get("alert_row_id") or message.get("id") or alert.get("id") or "")
        record = {
            "alert_id": alert_id,
            "attempts": attempts,
            "failure_stage": stage,
            "error": (error or "")[:2000],
            "dead_lettered_at": datetime.now(UTC).isoformat(),
            "original": message if isinstance(message, dict) else {"raw": str(message)[:2000]},
        }
        producer = await self._ensure_producer()
        if producer is None:
            raise RuntimeError("auto_triage_dlq_unavailable")
        await producer.send_and_wait(self._dlq_topic, value=record)
        _METRICS["dead_lettered"] += 1
        logger.error("auto_triage_worker.dead_lettered", alert_id=alert_id, stage=stage, attempts=attempts)

    async def _report_funnel_savings(self) -> None:
        """Log the funnel's per-interval savings: deduplicated vs. newly triaged.

        Counters are process-wide and monotonic, so each tick logs the *delta*
        for the window (default one hour). ``dedup_rate`` is the share of this
        interval's alerts that were answered without a new LLM triage — the
        number the SOC funnel exists to move.
        """
        interval = max(60, _SUMMARY_INTERVAL_S)
        previous = dict(_METRICS)
        try:
            while self._running:
                await asyncio.sleep(interval)
                current = dict(_METRICS)
                delta = {key: current[key] - previous.get(key, 0) for key in current}
                previous = current
                logger.info(
                    "auto_triage_worker.triage_summary",
                    interval_s=interval,
                    **funnel_savings_window(delta),
                )
        except asyncio.CancelledError:  # pragma: no cover — shutdown path
            pass
        except Exception as exc:  # noqa: BLE001 — reporting must never kill triage
            logger.warning("auto_triage_worker.triage_summary_failed", error=str(exc))

    async def stop(self) -> None:
        self._running = False
        if self._summary_task is not None:
            self._summary_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._summary_task
            self._summary_task = None
        if self._consumer is not None:
            await self._consumer.stop()
            self._consumer = None
        if self._producer is not None:
            with contextlib.suppress(Exception):
                await self._producer.stop()
            self._producer = None
        logger.info("auto_triage_worker.stopped", metrics=dict(_METRICS))

    async def triage(self, message: dict[str, Any]) -> dict[str, Any] | None:
        if not isinstance(message, dict) or message.get("canonical_content_version") != "splunk-content-v1":
            return await self._triage(message)
        alert_id = uuid.UUID(str(message["alert_row_id"]))
        tenant_id = uuid.UUID(str(message["tenant_id"]))
        run_id = uuid.uuid5(_NAMESPACE, f"{alert_id}:{WORKFLOW_VERSION}")
        from app.coordinator.intents import Policy

        coordinated = Policy().effective(tenant_id).coordinator_enabled
        pool = await ledger_module.coordinator_pool() if coordinated else await ledger_module.get_pool()
        if pool is None:
            raise CanonicalTriagePending("canonical_triage_database_unavailable")
        owner = uuid.uuid4()
        try:
            async with pool.acquire(timeout=10) as conn, conn.transaction():
                completed = await ledger_module.lock_canonical_triage(conn, tenant_id, alert_id, run_id)
                if completed:
                    return {"skipped": True, "reason": "canonical_verdict_already_persisted", "response_dispatched": False}
                await ledger_module.claim_triage(conn, tenant_id, alert_id, owner)
        except (TimeoutError, ledger_module.LedgerPersistError) as exc:
            raise CanonicalTriagePending("canonical_triage_lock_unavailable") from exc

        # No connection is checked out during provider work. If cancelled,
        # leave the lease intact until expiry. Provider completion is unknown.
        token = ledger_module.triage_owner.set(owner)
        try:
            return await self._triage(message)
        finally:
            ledger_module.triage_owner.reset(token)

    async def _triage(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Auto-triage one fused alert. Read-only (copilot): never dispatches a
        response. Returns a verdict summary dict, or None if unprocessable."""
        # Layer-1: Fusion already absorbed this source event — skip LLM/triage
        # spend unless operators disable AISOC_SKIP_FUSION_DUPLICATE_TRIAGE.
        if isinstance(message, dict):
            decision = str(
                message.get("fusion_decision")
                or (message.get("fusion") or {}).get("decision")
                or ""
            ).strip().lower()
            skip_dup = os.environ.get(
                "AISOC_SKIP_FUSION_DUPLICATE_TRIAGE", "true"
            ).strip().lower() not in {"0", "false", "no", "off"}
            if skip_dup and decision in {"duplicate", "duplicated", "deduplicated"}:
                _METRICS["deduplicated"] += 1
                logger.info(
                    "auto_triage_worker.skip_fusion_duplicate",
                    fusion_decision=decision,
                    alert_id=str(
                        message.get("alert_row_id")
                        or message.get("id")
                        or (message.get("alert") or {}).get("id")
                        or ""
                    ),
                )
                return {
                    "incident_id": str(message.get("incident_id") or message.get("id") or ""),
                    "skipped": True,
                    "reason": "fusion_duplicate",
                    "fusion_decision": decision,
                    "response_dispatched": False,
                }
        # Phase B4 — apply business-context rules on the post-fusion alert BEFORE
        # any triage work. A suppress rule drops the alert (no triage spend); a
        # severity/route/tag rule mutates the alert the agent reasons over.
        bc_matched: list[str] = []
        if self._business_context is not None and isinstance(message, dict) and isinstance(message.get("alert"), dict):
            bc = self._business_context.apply(message["alert"])
            bc_matched = bc.matched_rule_ids
            if bc.suppressed:
                _METRICS["bc_suppressed"] += 1
                alert_id = str(
                    message.get("alert_row_id")
                    or message.get("id")
                    or message["alert"].get("id")
                    or ""
                )
                tenant_raw = message.get("tenant_id") or message["alert"].get("tenant_id")
                policy_id = bc.suppress_policy_id or (bc_matched[-1] if bc_matched else "unknown")
                reason = bc.suppress_reason or f"business_context policy {policy_id}"
                try:
                    tid = uuid.UUID(str(tenant_raw)) if tenant_raw else uuid.uuid5(_NAMESPACE, "default")
                    await case_promoter.record_business_context_suppression(
                        alert_id,
                        tid,
                        policy_id=policy_id,
                        reason=reason,
                        owner=bc.suppress_owner,
                    )
                except Exception as exc:  # noqa: BLE001 — never wedge triage on audit write
                    logger.warning("auto_triage_worker.bc_suppress_persist_failed", error=str(exc))
                logger.info(
                    "auto_triage_worker.bc_suppressed",
                    matched=bc_matched,
                    policy_id=policy_id,
                    reason=reason,
                )
                return {
                    "incident_id": str(message.get("incident_id") or message.get("id") or ""),
                    "suppressed": True,
                    "business_context_rules": bc_matched,
                    "suppress_policy_id": policy_id,
                    "suppress_reason": reason,
                    "response_dispatched": False,
                }
            if bc.changed:
                _METRICS["bc_mutated"] += 1
                message = {**message, "alert": bc.alert}

        alert = message.get("alert") if isinstance(message, dict) else None
        tenant_resolution_error: PrivacyConfigurationError | None = None
        if isinstance(alert, dict):
            tenant_ref = message.get("tenant_id") or alert.get("tenant_id") or "default"
            try:
                resolved_tenant = await resolve_tenant_for_llm(tenant_ref, allow_default=True)
                canonical_tenant = normalize_tenant_uuid(resolved_tenant)
            except PrivacyConfigurationError as exc:
                # Deterministic triage remains available, but no protected LLM
                # or graph escalation may use the legacy UUID5 state tenant.
                tenant_resolution_error = exc
                canonical_tenant = None
            state = build_state(message, canonical_tenant_id=canonical_tenant)
        else:
            state = build_state(message)
        if state is None:
            logger.warning("auto_triage_worker.unprocessable", keys=sorted(message.keys()) if isinstance(message, dict) else None)
            return None

        # Phase 2 — Asset/CMDB enrichment (fail-soft; never overwrites raw evidence).
        await self._enrich_asset_context(state)

        governor = get_governor()
        # Canonical evidence key — NOT the raw alert (whose per-row id would
        # make every alert unique and defeat the funnel's dedup cache).
        fingerprint = evidence_signature(state)

        # Wave 1 — forward auto-suppression: if this signature has a trusted
        # prior benign/FP outcome, auto-resolve the repeat WITHOUT re-triage
        # (this is what makes alert volume actually shrink over time). Gated on
        # trust (human prior, or corroborated high-confidence AI prior).
        if _memory_suppression_enabled():
            suppressed = await self._maybe_suppress_from_memory(state, fingerprint, bc_matched)
            if suppressed is not None:
                return suppressed
            # Phase 4 — analyst override:v2 priors (coarse signature) suppress
            # repeat FP/benign even when the evidence fingerprint differs.
            override_suppressed = await self._maybe_suppress_from_override(state, bc_matched)
            if override_suppressed is not None:
                return override_suppressed

        decision = governor.check(str(state.tenant_id), fingerprint)

        tier: str
        cost_usd = 0.0
        tokens = 0
        reused_verdict = False
        model_version = None
        if decision.decision is Decision.DEDUPLICATED and decision.cached_verdict:
            _METRICS["deduplicated"] += 1
            verdict = decision.cached_verdict.get("verdict")
            confidence = float(decision.cached_verdict.get("confidence", 0.0))
            tier = "cached"
            reused_verdict = True
        else:
            cfg = None if tenant_resolution_error is not None else await self._resolve_tenant_llm(state.tenant_id)
            use_llm = decision.use_llm and not is_deterministic_mode() and cfg is not None
            # Bind a CostTracker so every LLM call on this path records its
            # token/cost (safe_ainvoke -> record_llm_call) — previously the
            # highest-volume LLM spend was recorded as $0 and invisible.
            async with CostTracker(run_id=str(state.run_id), tenant_id=str(state.tenant_id)) as tracker:
                if use_llm and cfg is not None:
                    # Route the LLM call through the tenant's BYOK key/model so
                    # auto-triage actually honours per-tenant credentials.
                    async with async_privacy_context(str(state.tenant_id)):
                        with llm_override(
                            api_key=cfg.api_key,
                            base_url=cfg.base_url,
                            model=cfg.model,
                        ):
                            state, tier = await self._llm_triage(state)
                else:
                    state = await run_triage(state)
                    tier = "deterministic"
                    _METRICS["deterministic"] += 1
                cost_usd = tracker.total_cost_usd
                tokens = tracker.total_tokens
                models = tracker.summary()["models"]
                if tier == "llm" and len(models) == 1:
                    model_version = models[0]
            verdict = state.verdict
            confidence = state.confidence
            # Never complete with a null/empty verdict (issue #571): if both the
            # LLM and deterministic paths somehow left it unset, fail safe to
            # needs_review so the alert is escalated to a human, not auto-closed.
            if not verdict:
                verdict = state.verdict = NEEDS_REVIEW
                if state.status is AgentStatus.COMPLETED:
                    state.status = AgentStatus.RUNNING
                _METRICS["needs_review_fallback"] += 1
                state.add_finding("Triage produced no verdict — defaulting to needs_review (escalated).")
            # Close the cost-governor loop: cache the verdict (so an alert flood
            # dedups instead of re-paying) and account the spend (so per-tenant
            # budgets + the circuit breaker actually fire). Best-effort.
            try:
                governor.record_verdict(
                    str(state.tenant_id),
                    fingerprint,
                    {"verdict": verdict, "confidence": confidence},
                    usd=cost_usd,
                    tokens=tokens,
                )
            except Exception as exc:  # noqa: BLE001 — governance accounting is best-effort
                logger.debug("auto_triage_worker.governor_record_failed", error=str(exc))

        # A deduplicated alert reproduces the verdict the identical evidence
        # already produced. When that verdict was auto-closeable the original
        # run ended auto-closed, so keep the same terminal state here instead
        # of reopening (and re-escalating) something already closed as benign.
        if reused_verdict and normalize_disposition(str(verdict or ""), default="") in AUTO_CLOSEABLE_DISPOSITIONS:
            state.status = AgentStatus.COMPLETED

        # Phase 2 — unified provisional risk (does not authorize Case/response).
        self._attach_unified_risk(state, message=message, confidence=float(confidence or 0.0))

        from app.coordinator.intents import Policy

        coordinated = tenant_resolution_error is None and Policy().effective(state.tenant_id).coordinator_enabled
        _METRICS["triaged"] += 1
        await self._record(
            state,
            coordinate=coordinated and _escalation_enabled() and tenant_resolution_error is None,
            tier=tier,
            verdict=verdict,
            confidence=confidence,
            tokens=tokens,
            cost_usd=cost_usd,
            signature=fingerprint,
            model_version=model_version,
        )

        # Wave 1 — write the durable outcome back as a per-signature prior so
        # autonomous closures compound (a later identical alert can suppress).
        if _memory_writeback_enabled() and verdict:
            with contextlib.suppress(Exception):
                await record_outcome(
                    str(state.tenant_id),
                    fingerprint,
                    disposition=str(verdict),
                    confidence=float(confidence or 0.0),
                    author=AI,
                    alert_id=(state.raw_alert or {}).get("id"),
                )
                _METRICS["outcome_written"] += 1

        # Issue #569 + product funnel P1 gate: only alerts that pass the
        # investigation gate (TP/escalate, or needs_review at high sev /
        # medium@≥0.70) enter deep investigation + case promotion. Noise
        # stays at funnel_stage=triaged for human queue review.
        if state.status is not AgentStatus.COMPLETED:
            alert_blob = message.get("alert") if isinstance(message.get("alert"), dict) else {}
            sev = str(
                alert_blob.get("severity")
                or (state.raw_alert or {}).get("severity")
                or "medium"
            )
            if passes_investigation_gate(
                disposition=str(verdict or ""),
                severity=sev,
                confidence=float(confidence or 0.0),
            ):
                if reused_verdict:
                    # The funnel promise: identical evidence is investigated
                    # once. Re-running the graph here would pay twice for the
                    # same investigation and produce a duplicate case.
                    logger.info(
                        "auto_triage_worker.escalation_reused",
                        run_id=str(state.run_id),
                        verdict=verdict,
                        severity=sev,
                        confidence=confidence,
                    )
                else:
                    await self._set_funnel_stage(state, INVESTIGATING)
                    if tenant_resolution_error is None:
                        if not coordinated:
                            await self._maybe_escalate(state)
                    else:
                        logger.warning(
                            "auto_triage_worker.escalation_skipped",
                            reason="canonical_tenant_unresolved",
                            error=str(tenant_resolution_error),
                        )
                # Case promotion is DB-only (the campaign key maps these
                # alerts onto the case the first sighting created).
                case_id = await self._maybe_promote_case(state, message)
            else:
                case_id = None
                logger.info(
                    "auto_triage_worker.investigation_gated",
                    run_id=str(state.run_id),
                    verdict=verdict,
                    severity=sev,
                    confidence=confidence,
                )
        else:
            case_id = None
            # Noise path: surface FP tag so /alerts filters + tuning see it.
            if normalize_disposition(str(verdict or ""), default="") in AUTO_CLOSEABLE_DISPOSITIONS:
                if await case_promoter.tag_false_positive((state.raw_alert or {}).get("id"), state.tenant_id):
                    _METRICS["fp_tagged"] += 1

        return {
            "run_id": str(state.run_id),
            "incident_id": str(state.incident_id),
            "tenant_id": str(state.tenant_id),
            "verdict": verdict,
            "confidence": confidence,
            "tier": tier,
            "business_context_rules": bc_matched,
            "case_id": case_id,
            # Copilot default: triage is read-only, response requires approval.
            "response_dispatched": False,
            "proposed_actions": [{"action_type": a.action_type, "requires_approval": a.requires_approval} for a in state.proposed_actions],
        }

    async def _maybe_suppress_from_override(
        self,
        state: InvestigationState,
        bc_matched: list[str],
    ) -> dict[str, Any] | None:
        """Phase 4 — suppress from analyst override:v2 institutional memory."""
        alert = state.raw_alert or {}
        try:
            prior = await lookup_human_override(str(state.tenant_id), alert)
        except Exception as exc:  # noqa: BLE001
            logger.debug("auto_triage_worker.override_lookup_failed", error=str(exc))
            return None
        if not should_suppress_from_override(prior):
            return None
        assert prior is not None
        disposition = normalize_disposition(
            str(prior.get("corrected_verdict") or ""), default=NEEDS_REVIEW
        )
        confidence = 0.95
        state.verdict = disposition
        state.confidence = confidence
        state.status = AgentStatus.COMPLETED
        state.confidence_basis = ["analyst_override: human FP/benign prior"]
        state.add_finding(
            f"Auto-resolved from analyst override memory: prior corrected_verdict={disposition}."
        )
        _METRICS["outcome_suppressed"] += 1
        _METRICS["triaged"] += 1
        await self._record(state, tier="override", verdict=disposition, confidence=confidence)
        if disposition in AUTO_CLOSEABLE_DISPOSITIONS:
            if await case_promoter.tag_false_positive(alert.get("id"), state.tenant_id):
                _METRICS["fp_tagged"] += 1
        with contextlib.suppress(Exception):
            fingerprint = get_governor().evidence_fingerprint(str(state.tenant_id), alert)
            await record_outcome(
                str(state.tenant_id),
                fingerprint,
                disposition=disposition,
                confidence=confidence,
                author=HUMAN,
                alert_id=alert.get("id"),
            )
        return {
            "run_id": str(state.run_id),
            "incident_id": str(state.incident_id),
            "tenant_id": str(state.tenant_id),
            "verdict": disposition,
            "confidence": confidence,
            "tier": "override",
            "suppressed_by_override": True,
            "business_context_rules": bc_matched,
            "response_dispatched": False,
            "proposed_actions": [],
        }

    async def _set_funnel_stage(self, state: InvestigationState, stage: str) -> None:
        """Best-effort funnel_stage bump while deep investigation runs."""
        alert_id = (state.raw_alert or {}).get("id")
        if not alert_id:
            return
        pool = await ledger_module.get_pool()
        if pool is None:
            return
        try:
            alert_uuid = uuid.UUID(str(alert_id))
        except (ValueError, TypeError):
            return
        try:
            async with pool.acquire() as conn, conn.transaction():
                await ledger_module._set_rls_context(conn, state.tenant_id)
                await conn.execute(
                    """
                    UPDATE alerts
                       SET funnel_stage = $3, updated_at = now()
                     WHERE id = $1 AND tenant_id = $2
                       AND funnel_stage NOT IN ('cased', 'ready_for_jira', 'jira_pushed')
                    """,
                    alert_uuid,
                    state.tenant_id,
                    stage,
                )
        except Exception as exc:  # noqa: BLE001
            logger.debug("auto_triage_worker.funnel_stage_failed", error=str(exc))

    async def _maybe_suppress_from_memory(
        self,
        state: InvestigationState,
        signature: str,
        bc_matched: list[str],
    ) -> dict[str, Any] | None:
        """Auto-resolve a repeat alert from a trusted prior outcome (Wave 1).

        Returns a summary dict (and short-circuits triage) when suppressed, else
        None. Best-effort: any lookup failure falls through to normal triage.
        """
        try:
            prior = await lookup_prior(str(state.tenant_id), signature)
        except Exception as exc:  # noqa: BLE001 — memory read is advisory
            logger.debug("auto_triage_worker.memory_lookup_failed", error=str(exc))
            return None
        if not should_auto_suppress(prior):
            return None

        assert prior is not None  # narrowed by should_auto_suppress
        disposition = normalize_disposition(prior.get("disposition"), default=NEEDS_REVIEW)
        confidence = float(prior.get("confidence", 0.9))
        count = int(prior.get("count", 1))
        author = str(prior.get("author", AI))

        state.verdict = disposition
        state.confidence = confidence
        state.status = AgentStatus.COMPLETED
        state.confidence_basis = [f"outcome_memory: prior {disposition} seen {count}x (author={author})"]
        state.add_finding(
            f"Auto-resolved from prior outcome memory: matches a prior {disposition} disposition "
            f"(seen {count}x, author={author}) — repeat suppressed without re-triage."
        )

        _METRICS["outcome_suppressed"] += 1
        _METRICS["triaged"] += 1
        await self._record(state, tier="memory", verdict=disposition, confidence=confidence)
        if disposition in AUTO_CLOSEABLE_DISPOSITIONS:
            if await case_promoter.tag_false_positive((state.raw_alert or {}).get("id"), state.tenant_id):
                _METRICS["fp_tagged"] += 1
        with contextlib.suppress(Exception):
            await record_outcome(
                str(state.tenant_id),
                signature,
                disposition=disposition,
                confidence=confidence,
                author=author,
                alert_id=(state.raw_alert or {}).get("id"),
            )
        with contextlib.suppress(Exception):
            await ledger_module.record_suppression(
                tenant_ref=str(state.tenant_id),
                signature=signature,
                alert_id=(state.raw_alert or {}).get("id"),
                disposition=disposition,
                prior_author=author,
            )
        logger.info(
            "auto_triage_worker.memory_suppressed",
            run_id=str(state.run_id),
            disposition=disposition,
            prior_count=count,
            author=author,
        )
        return {
            "run_id": str(state.run_id),
            "incident_id": str(state.incident_id),
            "tenant_id": str(state.tenant_id),
            "verdict": disposition,
            "confidence": confidence,
            "tier": "memory",
            "suppressed_by_memory": True,
            "business_context_rules": bc_matched,
            "response_dispatched": False,
            "proposed_actions": [],
        }

    async def _maybe_escalate(self, state: InvestigationState) -> None:
        """Run the full investigation graph for an escalated alert (issue #569).

        Shares the same graph runner as the manual investigations API. Every
        node is recorded to the ledger under the deterministic run_id, so a
        restart re-runs idempotently. Best-effort + budgeted — a failure or
        timeout leaves the durable verdict intact and the alert escalated.
        """
        if not _escalation_enabled():
            return
        try:
            async with CostTracker(run_id=str(state.run_id), tenant_id=str(state.tenant_id)):
                await run_escalation(state, budget=default_budget(), seq_start=1)
            _METRICS["escalated"] += 1
        except Exception as exc:  # noqa: BLE001 — escalation is best-effort over a durable verdict
            logger.warning("auto_triage_worker.escalation_failed", run_id=str(state.run_id), error=str(exc))

    async def _maybe_promote_case(self, state: InvestigationState, message: dict[str, Any]) -> str | None:
        """LEGACY writer call; `case_promoter.auto_case_enabled()` enforces retirement gates.

        CASE KIND (retired): the escalated-true-positive case (sibling alerts +
        SPL checklist). `services/correlation` does not produce this kind.
        """
        try:
            case_id = await case_promoter.promote_to_case(state, message=message)
            if case_id:
                _METRICS["cases_promoted"] += 1
            return case_id
        except Exception as exc:  # noqa: BLE001
            logger.warning("auto_triage_worker.case_promote_failed", run_id=str(state.run_id), error=str(exc))
            return None

    async def _enrich_asset_context(self, state: InvestigationState) -> None:
        raw = state.raw_alert or {}
        try:
            from app.enrichment.asset_context import enrich_alert_assets  # noqa: PLC0415

            result = await enrich_alert_assets(
                tenant_id=state.tenant_id,
                hostname=str(raw.get("hostname") or "") or None,
                ip=str(raw.get("src_ip") or "") or None,
            )
            # Store under a dedicated key — never mutate authoritative raw_event.
            enriched = dict(raw)
            enriched["asset_context"] = {
                "found": result.found,
                "stale": result.stale,
                "unavailable": result.unavailable,
                "reason": result.reason,
                **(result.context if result.found else {}),
            }
            state.raw_alert = enriched
            if result.found:
                state.add_finding(
                    f"Asset enrichment: {result.context.get('name')} "
                    f"criticality={result.context.get('criticality')} "
                    f"stale={result.stale} (source={result.context.get('source')})"
                )
            elif result.unavailable:
                state.add_finding(f"Asset enrichment unavailable ({result.reason}) — continuing without CMDB.")
        except Exception as exc:  # noqa: BLE001
            logger.debug("auto_triage_worker.asset_enrich_failed", error=str(exc))

    @staticmethod
    def _attach_unified_risk(
        state: InvestigationState,
        *,
        message: dict[str, Any],
        confidence: float,
    ) -> None:
        try:
            from app.risk.unified import assess_unified_risk  # noqa: PLC0415

            raw = state.raw_alert or {}
            asset_ctx = raw.get("asset_context") if isinstance(raw.get("asset_context"), dict) else {}
            alert_blob = message.get("alert") if isinstance(message.get("alert"), dict) else {}
            corr_count = 1
            if isinstance(message.get("incident_alert_count"), int):
                corr_count = max(1, int(message["incident_alert_count"]))
            risk = assess_unified_risk(
                alert_severity=str(alert_blob.get("severity") or raw.get("severity") or "medium"),
                detection_confidence=confidence,
                correlated_alert_count=corr_count,
                asset_criticality_points=int(asset_ctx.get("criticality_points") or 0),
            )
            enriched = dict(raw)
            enriched["unified_risk"] = risk.model_dump()
            state.raw_alert = enriched
            state.add_finding(
                f"Unified risk (provisional): score={risk.risk_score} band={risk.risk_band} "
                f"priority={risk.investigation_priority} urgency={risk.response_urgency}"
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("auto_triage_worker.unified_risk_failed", error=str(exc))

    async def _resolve_tenant_llm(self, tenant_id: uuid.UUID) -> Any:
        """Resolve the tenant's LLM config, or None to force deterministic triage."""
        try:
            cfg = await resolve_llm_config(str(tenant_id))
            return cfg if (cfg.allowed and cfg.api_key) else None
        except Exception as exc:  # noqa: BLE001 — resolver failure => deterministic
            logger.debug("auto_triage_worker.llm_resolve_failed", error=str(exc))
            return None

    async def _llm_triage(self, state: InvestigationState) -> tuple[InvestigationState, str]:
        try:
            state = await run_auto_triage(state)
            _METRICS["llm"] += 1
            return state, "llm"
        except Exception as exc:  # noqa: BLE001 — fall back to deterministic triage
            logger.warning("auto_triage_worker.llm_failed_fallback", error=str(exc))
            state = await run_triage(state)
            _METRICS["deterministic"] += 1
            return state, "deterministic"

    async def _record(
        self,
        state: InvestigationState,
        *,
        tier: str,
        verdict: Any,
        coordinate: bool = False,
        confidence: float,
        tokens: int = 0,
        cost_usd: float = 0.0,
        signature: str | None = None,
        model_version: str | None = None,
    ) -> None:
        """Durably persist the triage outcome (issue #571).

        Writes the verdict/confidence/rationale/recommendations to BOTH the
        ledger and the ``alerts`` row in one transaction. No DB configured =>
        no-op (returns without raising). A real DB error raises
        :class:`LedgerPersistError` so the caller retries / dead-letters — the
        Kafka offset is not committed until this succeeds.
        """
        rationale = _rationale_of(state)
        recommendations = [
            {
                "action_type": a.action_type,
                "description": a.description,
                "risk_level": a.risk_level.value if hasattr(a.risk_level, "value") else str(a.risk_level),
                "requires_approval": a.requires_approval,
                "target": a.target,
            }
            for a in state.proposed_actions
        ]
        persisted = await ledger_module.persist_auto_triage(
            coordinate=coordinate,
            run_id=state.run_id,
            alert_id=(state.raw_alert or {}).get("id"),
            tenant_ref=str(state.tenant_id),
            alert_summary=state.alert_summary or "",
            raw_alert=state.raw_alert or {},
            tier=tier,
            verdict=str(verdict) if verdict else NEEDS_REVIEW,
            confidence=float(confidence or 0.0),
            rationale=rationale,
            findings=list(state.findings),
            proposed_actions=recommendations,
            auto_closed=state.status is AgentStatus.COMPLETED,
            iterations=state.iteration_count,
            tokens=tokens,
            cost_usd=cost_usd,
            model_version=model_version,
        )

        if (coordinate or ledger_module.triage_owner.get() is not None) and not persisted:
            raise CanonicalTriagePending("canonical_verdict_not_persisted")

        # === Phase 2: Create Runbook Task for needs_review ===
        if str(verdict).strip().lower() == "needs_review":
            alert_id = (state.raw_alert or {}).get("id")
            task_created = await ledger_module.create_task_for_needs_review(
                alert_id=alert_id,
                tenant_ref=str(state.tenant_id),
                confidence=float(confidence or 0.0),
                rationale=rationale,
                signature=signature,
            )
            if task_created:
                logger.info(
                    "auto_triage_worker.task_created",
                    alert_id=alert_id,
                    task_type="manual_review",
                    verdict=verdict,
                )

    @staticmethod
    def get_metrics() -> dict[str, int]:
        return dict(_METRICS)


def worker_enabled() -> bool:
    """Off unless a Kafka broker is configured and it's not explicitly disabled."""
    if os.getenv("AISOC_AGENT_KAFKA_DISABLE", "").strip().lower() in {"1", "true", "yes", "on"}:
        return False
    return bool(os.getenv("KAFKA_BOOTSTRAP_SERVERS", "").strip())
