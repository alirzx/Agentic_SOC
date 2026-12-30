"""
Pillar-1 Investigation API
==========================
Endpoints:
  POST /api/v1/cases/{case_id}/investigate     → launch async investigation
  GET  /api/v1/investigations/{run_id}         → poll status + results
  GET  /api/v1/investigations/{run_id}/report.md
  GET  /api/v1/investigations/{run_id}/report.html
  GET  /api/v1/investigations/{run_id}/report.pdf  → weasyprint PDF
  WS   /api/v1/investigations/{run_id}/stream  → SSE-style step stream
"""

from __future__ import annotations

import asyncio
import json
import os
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import httpx
import structlog

from app.core.investigation_settings import investigation_settings
from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel

from app.api import investigation_run_store as run_store
from app.investigator import InvestigatorOrchestrator
from app.orchestrator.router import RouterOrchestrator
from app.privacy.tenant import require_run_owner, resolve_request_tenant, resolve_tenant_for_llm, trusted_workflow_tenant

logger = structlog.get_logger()
router = APIRouter(prefix="/api/v1", tags=["investigations"])

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
_REALTIME_URL = os.environ.get("REALTIME_URL", "http://realtime:4000")
_INTERNAL_TOKEN = os.environ.get("INTERNAL_TOKEN", "")

# ---------------------------------------------------------------------------
# Orchestrator selection
# ---------------------------------------------------------------------------
# T2.2: route /investigate through the four-agent ``RouterOrchestrator`` when
# the flag is on; otherwise keep the legacy ``InvestigatorOrchestrator`` path.
# Read at call time so operators can flip without restarting the service.
USE_ROUTER_FLAG = "AISOC_INVESTIGATE_USE_ROUTER"


def is_router_investigate_enabled() -> bool:
    """Return True if /investigate should use ``RouterOrchestrator`` (default off).

    Explicit truthy values (``1`` / ``true`` / ``yes`` / ``on`` / ``enabled``,
    case-insensitive) opt into the router path; everything else, including the
    unset case, keeps the investigator path. Mirrors the convention used by
    :func:`app.orchestrator.router.is_parallel_topology_enabled`.
    """
    raw = os.environ.get(USE_ROUTER_FLAG)
    if raw is None:
        return False
    return raw.strip().lower() in {"1", "true", "yes", "on", "enabled"}


# ---------------------------------------------------------------------------
# Durable run store (Redis + in-process fallback) — see investigation_run_store
# ---------------------------------------------------------------------------
_orch = InvestigatorOrchestrator()
_router_orch = RouterOrchestrator()


def _investigate_stream(
    *,
    case_id: str,
    alert_summary: str,
    raw_alert: dict[str, Any],
    tenant_id: str,
    run_id: UUID | None = None,
):
    """Pick the orchestrator at call time based on ``AISOC_INVESTIGATE_USE_ROUTER``.

    Both orchestrators expose an investigator-compatible ``stream`` /
    ``stream_kwargs`` surface that yields the same ``step`` / ``done`` /
    ``error`` event taxonomy, so the consumer below can stay shape-agnostic.
    """
    if is_router_investigate_enabled():
        return _router_orch.stream_kwargs(
            case_id=case_id,
            alert_summary=alert_summary,
            raw_alert=raw_alert,
            tenant_id=tenant_id,
            run_id=run_id,
        )
    return _orch.stream(
        case_id=case_id,
        alert_summary=alert_summary,
        raw_alert=raw_alert,
        tenant_id=tenant_id,
        run_id=run_id,
    )


# ---------------------------------------------------------------------------
# Request / Response schemas
# ---------------------------------------------------------------------------


class InvestigateRequest(BaseModel):
    alert_summary: str
    raw_alert: dict[str, Any] = {}
    tenant_id: str = "default"


class InvestigateResponse(BaseModel):
    run_id: str
    case_id: str
    status: str
    message: str


# ---------------------------------------------------------------------------
# Realtime broadcast helper
# ---------------------------------------------------------------------------


async def _emit_event(run_id: str, tenant_id: str, event: dict[str, Any]) -> None:
    """Forward an agent step event to the realtime service (best-effort)."""
    url = f"{_REALTIME_URL}/internal/agent-event"
    headers = {}
    if _INTERNAL_TOKEN:
        headers["x-internal-token"] = _INTERNAL_TOKEN
    payload = {
        "run_id": run_id,
        "tenant_id": tenant_id,
        "kind": event.get("kind", "step"),
        "agent": event.get("agent", "unknown"),
        "summary": event.get("summary", ""),
        "data": event.get("data"),
    }
    generation = event.get("generation")
    if type(generation) is int and 0 <= generation <= 2**53 - 1:
        payload["generation"] = generation
    try:
        async with httpx.AsyncClient(timeout=investigation_settings().realtime_timeout_seconds) as client:
            response = await client.post(url, json=payload, headers=headers)
            response.raise_for_status()
    except Exception as exc:  # noqa: BLE001
        logger.warning("realtime_emit_skipped", error_category=type(exc).__name__)


# ---------------------------------------------------------------------------
# Background task: runs investigation and streams steps to realtime service
# ---------------------------------------------------------------------------


def _safe_error_message(exc: Any, *, max_len: int = 500) -> str | None:
    """Return a short, non-secret error string for API/UI surfaces."""
    if exc is None:
        return None
    text = str(exc).replace("\r", " ").replace("\n", " ").strip()
    if not text:
        return None
    return text[:max_len]


async def _run_and_store(run_id: str, case_id: str, req: InvestigateRequest) -> None:
    audit_log: list[dict[str, Any]] = []
    # Reuse the API-issued run id as the ledger row id so consumers can
    # cross-reference the realtime stream and the persisted timeline.
    try:
        run_uuid = UUID(run_id)
    except (ValueError, TypeError):
        run_uuid = uuid4()
    try:
        # Use the streaming orchestrator so we can emit events progressively.
        # ``_investigate_stream`` picks investigator vs. router at call time
        # based on ``AISOC_INVESTIGATE_USE_ROUTER``.
        async for event in _investigate_stream(
            case_id=case_id,
            alert_summary=req.alert_summary,
            raw_alert=req.raw_alert,
            tenant_id=req.tenant_id,
            run_id=run_uuid,
        ):
            if event.get("type") == "step":
                audit_log.append(event)
                await run_store.mutate_run(run_id, audit_log=audit_log)
                await _emit_event(run_id, req.tenant_id, event)

            elif event.get("type") == "done":
                state_data = event.get("state", {})
                final_status = str(state_data.get("status") or "failed")
                if final_status not in {"completed", "failed", "cancelled"}:
                    final_status = "failed"
                state_error = state_data.get("error")
                if final_status == "completed" and state_error:
                    final_status = "failed"
                err_msg = (_safe_error_message(state_error) or "incomplete_analysis") if final_status == "failed" else None
                await run_store.update_run(
                    run_id,
                    {
                        "status": final_status,
                        "report_md": state_data.get("report_md", ""),
                        "report_md_fa": state_data.get("report_md_fa", ""),
                        "report_html": state_data.get("report_html", ""),
                        "audit_log": audit_log,
                        "recon": {key: value for key, value in (state_data.get("recon") or {}).items() if key != "history"},
                        "forensic": state_data.get("forensic", {}),
                        "responder": state_data.get("responder", {}),
                        "completed_at": datetime.utcnow().isoformat(),
                        "error": err_msg,
                    },
                )
                await _emit_event(
                    run_id,
                    req.tenant_id,
                    {
                        "kind": "completed" if final_status == "completed" else "error",
                        "agent": "orchestrator",
                        "summary": (
                            "Investigation completed"
                            if final_status == "completed"
                            else (err_msg or "Investigation failed")
                        ),
                        "data": {"status": final_status},
                    },
                )

            elif event.get("type") == "error":
                err_msg = _safe_error_message(event.get("error")) or "Investigation failed"
                await run_store.mutate_run(run_id, status="failed", error=err_msg)
                await _emit_event(
                    run_id,
                    req.tenant_id,
                    {
                        "kind": "error",
                        "agent": "orchestrator",
                        "summary": err_msg,
                        "data": {"status": "failed"},
                    },
                )

    except asyncio.CancelledError:
        await run_store.mutate_run(run_id, status="cancelled")
        raise
    except Exception as exc:  # noqa: BLE001
        err_msg = _safe_error_message(exc) or "Investigation failed"
        logger.error(
            "investigation_bg_task failed",
            run_id=run_id,
            error_category=type(exc).__name__,
            error=err_msg,
        )
        await run_store.mutate_run(run_id, status="failed", error=err_msg)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


async def _run_with_tkg_case(run_id, case_id, body, case_scope):
    from app.integrations.tkg.tools import case_grant

    token = case_grant.set(case_scope if not is_router_investigate_enabled() else None)
    try:
        await _run_and_store(run_id, case_id, body)
    finally:
        case_grant.reset(token)


@router.post("/cases/{case_id}/investigate", response_model=InvestigateResponse)
async def launch_investigation(
    case_id: str,
    body: InvestigateRequest,
    background_tasks: BackgroundTasks,
    request: Request,
):
    """Launch a Pillar-1 autonomous investigation for a case."""
    trusted_tenant = trusted_workflow_tenant(request, body.tenant_id)
    tenant_owner = await resolve_tenant_for_llm(trusted_tenant, allow_default=True)
    from app.coordinator import manual

    winner = await manual.launch(request, tenant_owner, "case", case_id)
    if winner:
        stored = await manual.get(request, winner)
        return InvestigateResponse(run_id=winner, case_id=case_id, status=stored["status"], message="Investigation accepted")
    run_id = str(uuid4())
    document = {
        "run_id": run_id,
        "case_id": case_id,
        "_tenant_owner": tenant_owner,
        "status": "running",
        "started_at": datetime.now(UTC).isoformat(),
    }
    try:
        raw_nonce = request.headers.get("X-Idempotency-Key")
        nonce = UUID(raw_nonce) if raw_nonce else None
        winner = await run_store.claim_launch(run_id, document, f"case/{case_id}", nonce)
    except ValueError as exc:
        raise HTTPException(422, "Invalid investigation idempotency key") from exc
    except RuntimeError as exc:
        raise HTTPException(503, "Investigation launch unavailable") from exc
    if winner != run_id:
        existing = await _load_run_or_404(winner)
        await require_run_owner(request, existing.get("_tenant_owner"))
        return InvestigateResponse(run_id=winner, case_id=case_id,
                                  status=existing["status"], message="Investigation already launched.")
    trusted_body = body.model_copy(update={"tenant_id": tenant_owner})
    from app.integrations.tkg.recon import verify_grant

    case_scope = verify_grant(request.headers.get("X-AiSOC-TKG-Grant"), tenant_owner, case_id, case=True)
    if case_scope:
        background_tasks.add_task(_run_with_tkg_case, run_id, case_id, trusted_body, case_scope)
    else:
        background_tasks.add_task(_run_and_store, run_id, case_id, trusted_body)
    logger.info("investigation.launched", run_id=run_id, case_id=case_id)
    return InvestigateResponse(
        run_id=run_id,
        case_id=case_id,
        status="running",
        message=f"Investigation started. Poll GET /api/v1/investigations/{run_id}",
    )


@router.post("/investigations/{run_id}/cancel")
async def cancel_investigation(run_id: str, request: Request):
    from app.coordinator.manual import cancel_requested

    return await cancel_requested(request, run_id)


async def _load_run_or_404(run_id: str, request=None) -> dict[str, Any]:
    if request is not None:
        from app.coordinator import manual

        durable = await manual.get(request, run_id)
        if durable:
            return durable
    run = await run_store.get_run(run_id)
    if run and run.get("status") in run_store.TERMINAL_STATES:
        return run
    # A running cache entry may outlive a missed terminal write.
    try:
        from app.investigator import ledger

        row = await ledger.fetch_run(UUID(run_id), resolve_request_tenant(request) if request else None)
    except (ValueError, TypeError, ImportError):
        row = None
    if run and (
        not row or str(row.get("tenant_id")) != run.get("_tenant_owner")
        or row.get("status") not in run_store.TERMINAL_STATES
    ):
        return run
    if not row:
        raise HTTPException(status_code=404, detail="Investigation run not found")
    started = row.get("started_at")
    completed = row.get("completed_at")
    hydrated = {
        "run_id": run_id,
        "case_id": str(row.get("case_id") or ""),
        "_tenant_owner": str(row["tenant_id"]) if row.get("tenant_id") else None,
        "status": str(row.get("status") or "running"),
        "started_at": started.isoformat() if hasattr(started, "isoformat") else str(started or ""),
        "completed_at": completed.isoformat() if hasattr(completed, "isoformat") else (
            str(completed) if completed else None
        ),
        "error": row.get("error"),
        "report_md": row.get("report_md") or "",
        "report_md_fa": row.get("report_md_fa") or "",
        "report_html": "",
        "audit_log": [],
    }
    return {**(run or {}), **hydrated, "audit_log": (run or {}).get("audit_log", [])}


@router.get("/investigations/{run_id}")
async def get_investigation(run_id: str, request: Request):
    """Poll investigation status and results."""
    run = await _load_run_or_404(run_id, request)
    await require_run_owner(request, run.get("_tenant_owner"))
    slim = {k: v for k, v in run.items() if k not in ("report_md", "report_html", "_tenant_owner")}
    if isinstance(slim.get("recon"), dict):
        slim["recon"] = {key: value for key, value in slim["recon"].items() if key != "history"}
    return slim


@router.get("/investigations/{run_id}/report.md", response_class=PlainTextResponse)
async def get_report_md(run_id: str, request: Request, lang: str = "en"):
    """Download the Markdown incident report (``lang=en|fa|both``)."""
    run = await _load_run_or_404(run_id, request)
    await require_run_owner(request, run.get("_tenant_owner"))
    en = (run.get("report_md") or "").strip()
    fa = (run.get("report_md_fa") or "").strip()
    partial = run["status"] == "failed" and bool(en or fa)
    if run["status"] != "completed" and not partial:
        raise HTTPException(status_code=409, detail=f"Investigation is {run['status']}")
    if not en and not fa:
        raise HTTPException(status_code=404, detail="Report unavailable")
    if partial:
        if en:
            en = "> Partial report. Investigation failed. Evidence is incomplete.\n\n" + en
        if fa:
            fa = "> گزارش ناقص است. بررسی ناموفق بود.\n\n" + fa
    choice = (lang or "en").strip().lower()
    if choice in {"fa", "fa-ir", "persian", "farsi"}:
        if not fa:
            raise HTTPException(status_code=404, detail="Persian report not yet generated")
        return fa
    if choice in {"both", "bilingual", "en+fa"}:
        parts = []
        if en:
            parts.append("# English\n\n" + en)
        if fa:
            parts.append("# فارسی\n\n" + fa)
        return "\n\n---\n\n".join(parts) if parts else ""
    if not en:
        raise HTTPException(status_code=404, detail="English report unavailable")
    return en


@router.post("/investigations/{run_id}/report.fa")
async def generate_report_fa(run_id: str, request: Request):
    """Generate (or refresh) the Persian SOC report from the English artifact."""
    from uuid import UUID as _UUID

    from app.investigator import ledger as ledger_mod
    from app.investigator.persian_report import write_persian_soc_report
    from app.privacy.context import PrivacyConfigurationError, async_privacy_context

    run = await _load_run_or_404(run_id, request)
    await require_run_owner(request, run.get("_tenant_owner"))
    if run["status"] != "completed":
        raise HTTPException(status_code=409, detail=f"Investigation is {run['status']}")
    english = (run.get("report_md") or "").strip()
    if not english:
        raise HTTPException(status_code=404, detail="English report missing")
    case_id = str(run.get("case_id") or run_id)
    tenant_owner = run.get("_tenant_owner")
    try:
        run_uuid = _UUID(str(run_id))
        tenant_uuid = _UUID(str(tenant_owner)) if tenant_owner else None
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="invalid run or tenant id") from exc

    # Privacy-required deployments need a bound tenant session before any LLM call.
    privacy_tenant: str | None = None
    try:
        privacy_tenant = await resolve_tenant_for_llm(
            str(tenant_owner or ""),
            allow_default=False,
        )
    except PrivacyConfigurationError:
        try:
            authenticated = resolve_request_tenant(request)
            if authenticated:
                privacy_tenant = await resolve_tenant_for_llm(
                    authenticated,
                    allow_default=False,
                )
        except PrivacyConfigurationError as exc:
            logger.warning(
                "report_fa.privacy_tenant_unresolved",
                run_id=run_id,
                error=str(exc),
            )

    async def _generate() -> str:
        return await write_persian_soc_report(
            case_id=case_id,
            english_md=english,
            context=str(run.get("alert_summary") or "")[:4000],
        )

    if privacy_tenant:
        async with async_privacy_context(privacy_tenant):
            persian = await _generate()
    else:
        persian = await _generate()

    if tenant_uuid is not None and persian.strip():
        await ledger_mod.record_artifact(
            run_id=run_uuid,
            tenant_id=tenant_uuid,
            kind="report_md_fa",
            content=persian,
        )
    # Keep in-memory run store fresh for subsequent GETs.
    try:
        stored = await run_store.get_run(run_id)
        if isinstance(stored, dict):
            stored["report_md_fa"] = persian
            await run_store.put_run(run_id, stored)
    except Exception:  # noqa: BLE001
        logger.debug("report_fa.run_store_update_skipped", run_id=run_id)
    return {
        "run_id": run_id,
        "case_id": case_id,
        "chars": len(persian),
        "report_md_fa": persian,
        "privacy_bound": bool(privacy_tenant),
    }


@router.get("/investigations/{run_id}/report.html", response_class=HTMLResponse)
async def get_report_html(run_id: str, request: Request):
    """Download the HTML incident report."""
    run = await _load_run_or_404(run_id, request)
    await require_run_owner(request, run.get("_tenant_owner"))
    if run["status"] != "completed":
        raise HTTPException(status_code=409, detail=f"Investigation is {run['status']}")
    return run.get("report_html", "<html><body>No report yet.</body></html>")


@router.get("/investigations/{run_id}/report.pdf")
async def get_report_pdf(run_id: str, request: Request):
    """Download the PDF incident report (rendered from HTML via weasyprint)."""
    from fastapi.responses import Response as FastAPIResponse

    run = await _load_run_or_404(run_id, request)
    await require_run_owner(request, run.get("_tenant_owner"))
    if run["status"] != "completed":
        raise HTTPException(status_code=409, detail=f"Investigation is {run['status']}")

    html_content: str = run.get("report_html", "")
    if not html_content:
        raise HTTPException(status_code=404, detail="Report not yet generated")

    try:
        import weasyprint  # type: ignore

        pdf_bytes: bytes = weasyprint.HTML(string=html_content).write_pdf()
        return FastAPIResponse(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="aisoc-report-{run_id}.pdf"'},
        )
    except ImportError as exc:
        # weasyprint not installed — return the HTML with a PDF content-type note
        raise HTTPException(
            status_code=501,
            detail="PDF generation requires weasyprint. Install with: pip install weasyprint",
        ) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail="PDF generation failed") from exc


@router.websocket("/investigations/{run_id}/stream")
async def stream_investigation(ws: WebSocket, run_id: str):
    """
    WebSocket stream: emits per-step JSON events as the pipeline progresses.

    Two modes:
    1. If the run is already in the durable store (background task is running),
       replay its current audit_log and then long-poll for completion.
    2. If query params case_id + alert_summary are supplied, run a fresh
       investigation directly on this connection (dev/test use-case).
    """
    authenticated = resolve_request_tenant(ws)
    if not authenticated:
        await ws.close(code=1008)
        return
    owner = await resolve_tenant_for_llm(authenticated, allow_default=True)
    from app.coordinator import manual

    run = await manual.get(ws, run_id) or await run_store.get_run(run_id)
    if run is not None:
        if run.get("_tenant_owner") != owner:
            await ws.close(code=1008)
            return
    elif os.getenv("AISOC_INVESTIGATION_ADHOC_WS_ENABLED", "0").lower() not in {"1", "true", "yes"}:
        await ws.close(code=1008)
        return
    case_id = ws.query_params.get("case_id", run_id)
    alert_summary = ws.query_params.get("alert_summary", "")
    tenant_id = owner

    await ws.accept()
    try:
        # If a background run exists, tail it via polling
        if run is not None:
            seen = 0
            while True:
                current = await manual.get(ws, run_id) or await run_store.get_run(run_id) or {}
                audit = current.get("audit_log", [])
                for entry in audit[seen:]:
                    await ws.send_text(json.dumps({"type": "step", **entry}))
                seen = len(audit)

                status = current.get("status", "running")
                if status in ("completed", "failed", "cancelled"):
                    await ws.send_text(
                        json.dumps(
                            {
                                "type": "done" if status == "completed" else "error",
                                "case_id": case_id,
                                "status": status,
                                "error": current.get("error"),
                            }
                        )
                    )
                    break
                await asyncio.sleep(0.5)
        else:
            # Direct streaming for ad-hoc calls; orchestrator selected by flag.
            async for event in _investigate_stream(
                case_id=case_id,
                alert_summary=alert_summary,
                raw_alert={},
                tenant_id=tenant_id,
            ):
                await ws.send_text(json.dumps(event))
    except WebSocketDisconnect:
        logger.info("ws.disconnected", run_id=run_id)
    except Exception as exc:  # noqa: BLE001
        logger.error("ws.error", run_id=run_id, error_category=type(exc).__name__)
        await ws.close(code=1011)
