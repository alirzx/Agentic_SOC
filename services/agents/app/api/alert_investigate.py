"""Alert-scoped AI Investigation — powers Alert Detail "Start AI Investigation".

``POST /api/v1/agents/investigate`` starts the Pillar-1 InvestigatorOrchestrator
(recon → forensic → responder → report) in the background and returns
``status=running`` immediately. Poll ``GET /api/v1/agents/investigations/{id}``
for the finished report. This keeps Next.js / browser proxies from timing out
on cold LLM runs (~60s+) and surfacing a false 500 while the agent is still
working.

Live LLM calls go through :func:`app.llm.factory.make_chat_model` (roles
``recon`` / ``investigation`` / ``report``), so pointing ``OPENAI_BASE_URL`` at
an OpenAI-compatible gateway (e.g. Arvan Cloud AI / DeepSeek-V4-Flash) is enough
to drive this path — no code change per provider.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import structlog
from fastapi import APIRouter, HTTPException, Request
from app.core.investigation_activity import InvestigationActivity
from pydantic import BaseModel, Field

from app.api import investigation_run_store as run_store
from app.investigator import InvestigatorOrchestrator
from app.privacy.context import PrivacyConfigurationError
from app.llm.gateway_config import validate_gateway_config
from app.privacy.tenant import require_run_owner, resolve_request_tenant, resolve_tenant_for_llm, trusted_workflow_tenant

logger = structlog.get_logger()

router = APIRouter(prefix="/api/v1/agents", tags=["agents-investigate"])

_background_tasks: set[asyncio.Task[None]] = set()


class AlertInvestigateRequest(BaseModel):
    """Body from the web console (camelCase) or internal callers (snake_case)."""

    alertId: str | None = None
    alert_id: str | None = None
    alert_summary: str = ""
    raw_alert: dict[str, Any] = Field(default_factory=dict)
    tenant_id: str = "default"
    # When API Tier-2 preflight aggregated siblings into a case, investigate
    # against that case_id so related alerts are loaded from the case.
    case_id: str | None = None
    caseId: str | None = None


class AgentActionOut(BaseModel):
    type: str
    target: str
    status: str = "proposed"


class AgentInvestigationOut(BaseModel):
    knowledge: str | None = None
    generation: int | None = None
    reassessment_id: str | None = None
    reassessment_status: str | None = None
    parent_id: str | None = None
    activity: list[InvestigationActivity] = Field(default_factory=list, max_length=64)
    id: str
    alertId: str
    status: str
    findings: str | None = None
    recommendations: list[str] | None = None
    actions: list[AgentActionOut] | None = None
    startedAt: str
    completedAt: str | None = None
    model: str | None = None
    error: str | None = None
    caseId: str | None = None
    relatedAlertIds: list[str] | None = None
    pivot: dict[str, Any] | None = None
    # Mid-run progress for Alert Detail pollers (recon|forensic|responder|report).
    stage: str | None = None


def _resolve_alert_id(req: AlertInvestigateRequest) -> str:
    alert_id = (req.alertId or req.alert_id or "").strip()
    if not alert_id:
        raise HTTPException(status_code=422, detail="alertId is required")
    return alert_id


def _build_summary(req: AlertInvestigateRequest, alert_id: str) -> str:
    if req.alert_summary.strip():
        return req.alert_summary.strip()
    raw = req.raw_alert or {}
    title = str(raw.get("title") or raw.get("name") or "").strip()
    description = str(raw.get("description") or raw.get("narrative") or "").strip()
    severity = str(raw.get("severity") or "").strip()
    parts = [p for p in (title, description) if p]
    if not parts:
        return f"Investigate alert {alert_id}"
    head = " — ".join(parts[:2])
    if severity:
        return f"[{severity}] {head}"
    return head


def _map_recommendations(responder: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for item in responder.get("recommended_actions") or []:
        if isinstance(item, dict):
            action = str(item.get("description") or item.get("action") or "").strip()
            if action:
                out.append(action)
        elif isinstance(item, str) and item.strip():
            out.append(item.strip())
    for step in responder.get("containment_steps") or []:
        text = str(step).strip()
        if text and text not in out:
            out.append(text)
    unique = {}
    for recommendation in out:
        unique.setdefault(" ".join(recommendation.split()).casefold(), recommendation)
    return list(unique.values())[:20]


def _map_actions(responder: dict[str, Any]) -> list[AgentActionOut]:
    proposals = {}
    for item in responder.get("recommended_actions") or []:
        if not isinstance(item, dict):
            continue
        name, target = item.get("action") or item.get("type"), item.get("target")
        if not isinstance(name, str) or not isinstance(target, str):
            continue
        name, target = name.strip(), target.strip()
        if 0 < len(name) <= 120 and 0 < len(target) <= 200:
            proposals.setdefault((name.casefold(), target), AgentActionOut(type=name, target=target, status="proposed"))
    return list(proposals.values())[:15]


def _findings_markdown(state: Any) -> str:
    report = getattr(state, "report_md", None) or ""
    if isinstance(report, str) and report.strip():
        return report.strip()
    bits: list[str] = []
    recon = getattr(state, "recon", None)
    forensic = getattr(state, "forensic", None)
    if recon is not None and getattr(recon, "summary", None):
        bits.append(f"## Recon\n{recon.summary}")
    if forensic is not None and getattr(forensic, "summary", None):
        bits.append(f"## Forensic\n{forensic.summary}")
    mitre = getattr(recon, "mitre_techniques", None) if recon is not None else None
    if mitre:
        bits.append("## MITRE\n" + ", ".join(str(t) for t in mitre[:25]))
    return "\n\n".join(bits) if bits else "Investigation completed with no narrative report."


_TERMINAL_STAGE = {"completed": "done", "failed": "failed", "cancelled": "cancelled", "closed": "done"}


async def _store_result(run_id: str, tenant_id: str, result: AgentInvestigationOut) -> None:
    # Preserve the launch's Case association, related alerts and pivot metadata.
    fields = result.model_dump(exclude={"relatedAlertIds", "pivot", "activity"})
    if await run_store.update_run(run_id, fields) is None:
        await run_store.put_run(run_id, {**fields, "_tenant_owner": tenant_id})


async def _run_investigation(
    *,
    run_id: str,
    alert_id: str,
    summary: str,
    raw_alert: dict[str, Any],
    tenant_id: str,
    model_name: str | None,
    started_at: str,
    investigation_case_id: str | None = None,
) -> None:
    """Persist background investigation output for the authenticated tenant."""
    try:
        # Prefer the Tier-2 aggregated case so fetch_related_alerts loads siblings.
        orchestrator_case_id = (investigation_case_id or "").strip() or alert_id
        try:
            run_uuid = UUID(run_id)
        except (ValueError, TypeError):
            run_uuid = uuid4()
        # Reuse the poll id as the ledger run id so restart recovery can join them.
        state = await InvestigatorOrchestrator().run(
            case_id=orchestrator_case_id,
            alert_summary=summary,
            raw_alert=raw_alert or {"alert_id": alert_id},
            tenant_id=tenant_id,
            run_id=run_uuid,
        )
        completed_at = datetime.now(UTC).isoformat()
        status = state.status if state.status in ("completed", "cancelled") else "failed"
        if state.error and status not in {"failed", "cancelled"}:
            status = "failed"
        responder = state.responder.model_dump(mode="json") if state.responder else {}
        result = AgentInvestigationOut(
            id=run_id,
            alertId=alert_id,
            caseId=investigation_case_id,
            status=status,
            findings=_findings_markdown(state) if status != "failed" else "Investigation failed",
            recommendations=_map_recommendations(responder) if status != "failed" else [],
            actions=_map_actions(responder) if status == "completed" else [],
            startedAt=started_at,
            completedAt=completed_at,
            model=model_name,
            error="Investigation failed" if status == "failed" else None,
            stage=_TERMINAL_STAGE.get(status),
        )
        await _store_result(run_id, tenant_id, result)
        logger.info(
            "alert_investigate.done",
            run_id=run_id,
            alert_id=alert_id,
            status=status,
            findings_len=len(result.findings or ""),
            recommendations=len(result.recommendations or []),
        )
    except asyncio.CancelledError:
        await run_store.mutate_run(run_id, status="cancelled", stage="cancelled", completedAt=datetime.now(UTC).isoformat())
        raise
    except Exception as exc:  # noqa: BLE001 - persist a sanitized failure for polling
        completed_at = datetime.now(UTC).isoformat()
        logger.error("alert_investigate.failed", run_id=run_id, alert_id=alert_id, error_category=type(exc).__name__)
        result = AgentInvestigationOut(
            id=run_id,
            alertId=alert_id,
            caseId=investigation_case_id,
            status="failed",
            findings=None,
            recommendations=[],
            actions=[],
            startedAt=started_at,
            completedAt=completed_at,
            model=model_name,
            error="Investigation failed",
            stage="failed",
        )
        await _store_result(run_id, tenant_id, result)


@router.post("/investigate", response_model=AgentInvestigationOut)
async def investigate_alert(req: AlertInvestigateRequest, request: Request) -> AgentInvestigationOut:
    """Start a tenant-bound background investigation; poll for its result."""
    alert_id = _resolve_alert_id(req)
    summary = _build_summary(req, alert_id)

    # Body tenant_id is never proof of identity when privacy protection is enabled.
    try:
        trusted_ref = trusted_workflow_tenant(request, req.tenant_id)
    except PrivacyConfigurationError as exc:
        raise HTTPException(status_code=403, detail="Trusted tenant required") from exc
    try:
        tenant_id = await resolve_tenant_for_llm(trusted_ref, allow_default=True)
    except PrivacyConfigurationError as exc:
        raise HTTPException(status_code=503, detail="Tenant resolution unavailable") from exc

    from app.coordinator import manual

    winner = await manual.launch(request, tenant_id, "alert", alert_id)
    if winner:
        return await get_alert_investigation(winner, request)
    gateway = validate_gateway_config()
    model_name = gateway.get("model_investigation")
    run_id = str(uuid4())
    started_at = datetime.now(UTC).isoformat()
    case_id = (req.case_id or req.caseId or "").strip() or None
    raw = req.raw_alert or {"alert_id": alert_id}
    pivot = raw.get("tier2_ip_pivot") if isinstance(raw.get("tier2_ip_pivot"), dict) else None
    related_ids = None
    if isinstance(pivot, dict) and isinstance(pivot.get("related_alert_ids"), list):
        related_ids = [str(x) for x in pivot["related_alert_ids"] if x]
    pending = AgentInvestigationOut(
        id=run_id,
        alertId=alert_id,
        status="running",
        findings=None,
        recommendations=[],
        actions=[],
        startedAt=started_at,
        completedAt=None,
        model=model_name,
        error=None,
        caseId=case_id,
        relatedAlertIds=related_ids,
        pivot=pivot,
        stage="queued",
    )
    try:
        raw_nonce = request.headers.get("X-Idempotency-Key")
        nonce = UUID(raw_nonce) if raw_nonce else None
        winner = await run_store.claim_launch(
            run_id, {**pending.model_dump(), "_tenant_owner": tenant_id}, f"alert/{alert_id}", nonce,
        )
    except ValueError as exc:
        raise HTTPException(422, "Invalid investigation idempotency key") from exc
    except RuntimeError as exc:
        raise HTTPException(503, "Investigation launch unavailable") from exc
    if winner != run_id:
        return await get_alert_investigation(winner, request)
    logger.info(
        "alert_investigate.start",
        run_id=run_id,
        alert_id=alert_id,
        case_id=case_id,
        llm_configured=gateway.get("llm_configured"),
        model=model_name,
        base_url=gateway.get("base_url_normalized_sanitized"),
    )
    from app.integrations.tkg.recon import verify_grant
    from app.integrations.tkg.tools import grant

    # The background task inherits this context. A request body never supplies it.
    scope = grant.set(verify_grant(request.headers.get("X-AiSOC-TKG-Grant"), tenant_id, alert_id))
    task = asyncio.create_task(
        _run_investigation(
            run_id=run_id,
            alert_id=alert_id,
            summary=summary,
            raw_alert=raw,
            tenant_id=tenant_id,
            model_name=model_name,
            started_at=started_at,
            investigation_case_id=case_id,
        )
    )
    grant.reset(scope)
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)
    return pending


@router.get("/investigations/{run_id}", response_model=AgentInvestigationOut)
async def get_alert_investigation(run_id: str, request: Request) -> AgentInvestigationOut:
    """Poll run status only for the authenticated tenant owner."""
    from app.coordinator import manual

    durable = await manual.get(request, run_id)
    if durable:
        if "alertId" not in durable:
            raise HTTPException(404, "Alert investigation not found")
        return AgentInvestigationOut.model_validate(durable)
    run = await run_store.get_run(run_id)
    if run:
        await require_run_owner(request, run.get("_tenant_owner"))
    if not run or run.get("status") not in run_store.TERMINAL_STATES:
        run = await _hydrate_from_ledger(run_id, cached=run, tenant=resolve_request_tenant(request)) or run
    if not run:
        raise HTTPException(status_code=404, detail="Investigation run not found")
    await require_run_owner(request, run.get("_tenant_owner"))
    if "id" not in run:
        return AgentInvestigationOut(
            id=run_id,
            alertId=str(run.get("alertId") or ""),
            status=str(run.get("status") or "running"),
            startedAt=str(run.get("startedAt") or datetime.now(UTC).isoformat()),
            model=run.get("model"),
            stage=run.get("stage"),
        )
    return AgentInvestigationOut.model_validate(run)


async def _hydrate_from_ledger(run_id: str, *, cached=None, tenant=None) -> dict[str, Any] | None:
    """Rebuild a poll document from ``investigation_runs`` when the store misses."""
    try:
        from app.investigator import ledger
    except ImportError:
        return None
    try:
        row = await ledger.fetch_run(UUID(run_id), tenant)
    except (ValueError, TypeError):
        return None
    if not row:
        return None
    if cached and (
        str(row.get("tenant_id")) != cached.get("_tenant_owner")
        or row.get("status") not in run_store.TERMINAL_STATES
    ):
        return None
    started = row.get("started_at")
    completed = row.get("completed_at")
    status = str(row.get("status") or "running")
    source_alert_id = row.get("source_alert_id")
    case_id = str(row.get("case_id") or "")
    doc = {
        "id": run_id,
        "alertId": source_alert_id or case_id,
        "caseId": case_id if source_alert_id and case_id != source_alert_id else None,
        "status": status,
        "findings": row.get("report_md") or None,
        "recommendations": [],
        "actions": [],
        "startedAt": started.isoformat() if hasattr(started, "isoformat") else str(started or ""),
        "completedAt": completed.isoformat() if hasattr(completed, "isoformat") else (
            str(completed) if completed else None
        ),
        "model": row.get("model_used"),
        "error": row.get("error"),
        "stage": _TERMINAL_STAGE.get(status),
        "_tenant_owner": str(row["tenant_id"]) if row.get("tenant_id") else None,
    }
    if cached:
        doc = {**cached, **{key: doc[key] for key in ("status", "findings", "completedAt", "model", "error", "stage")}}
    # The active writer can still publish fuller output. A poll read must never write over it.
    return doc


@router.get("/llm-status")
async def llm_status() -> dict[str, Any]:
    """Safe diagnostics for the OpenAI-compatible gateway (no secrets)."""
    return validate_gateway_config()
