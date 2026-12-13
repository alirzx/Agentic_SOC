"""Agent-facing endpoints — capability tools + AI Investigation proxy.

Workstream 4 covers ``GET /agents/tools`` (connector capability catalogue).
This module also hosts ``POST /agents/investigate`` — the Alert Detail
"Start AI Investigation" button. That path loads the tenant-scoped alert
here, then proxies a synchronous investigation to the agents service
(DeepSeek / OpenAI-compatible via ``OPENAI_BASE_URL``).
"""

from __future__ import annotations

import logging
import os
import re
from typing import Annotated, Any
from uuid import UUID

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException
from app.core.investigation_activity import InvestigationActivity
from pydantic import BaseModel, Field
from sqlalchemy import select

from app.api.v1.deps import AuthUser, DBSession, require_permission
from app.api.v1.endpoints.connectors import _fetch_catalog, _safe_log_val
from app.models.alert import Alert
from app.models.connector import Connector
from app.services.agents_tenant_auth import AgentsTenantAuthError, investigation_approval, signed_tenant_headers, tkg_grant
from app.services.alert_contextual_explanation import (
    build_explanation_record,
    explanation_for_agents,
    get_stored_explanation,
    merge_explanation_into_enrichment,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/agents", tags=["agents"])

_AGENTS_URL = (os.getenv("AGENTS_SERVICE_URL") or os.getenv("AGENTS_API_URL") or "http://agents:8084").rstrip("/")
_SAFE_PROXY_PATH_RE = re.compile(r"^/[A-Za-z0-9_\-./%]*$")
_INVESTIGATE_TIMEOUT_SECONDS = float(os.getenv("AISOC_ALERT_INVESTIGATE_TIMEOUT", "180"))
_EXPLAIN_TIMEOUT_SECONDS = float(os.getenv("AISOC_ALERT_EXPLAIN_TIMEOUT", "90"))


def _tenant_headers(
    tenant_id: UUID, *, tkg_alert: UUID | None = None, idempotency_key: UUID | None = None,
    approval: dict[str, str] | None = None,
) -> dict[str, str]:
    try:
        headers = signed_tenant_headers(tenant_id)
        if tkg_alert is not None:
            headers["X-AiSOC-TKG-Grant"] = tkg_grant(tenant_id, tkg_alert)
        if idempotency_key is not None:
            headers["X-Idempotency-Key"] = str(idempotency_key)
        if approval:
            headers["X-Investigation-Approval"] = approval["X-Investigation-Approval"]
        return headers
    except AgentsTenantAuthError as exc:
        raise HTTPException(status_code=503, detail="Agents tenant authentication is not configured") from exc


# --------------------------------------------------------------- Pydantic schemas


class AgentToolDescriptor(BaseModel):
    """One callable verb on one connector instance, as the agent sees it."""

    name: str = Field(
        description=(
            "Stable unique identifier for this tool, formatted as "
            "'<connector_instance_id>.<capability>'."
        ),
    )
    connector_id: str = Field(description="Connector instance UUID.")
    connector_type: str = Field(description="Catalog connector type, e.g. 'crowdstrike'.")
    connector_name: str = Field(
        description="Operator-chosen instance display name (e.g. 'CrowdStrike — prod').",
    )
    category: str = Field(description="Catalog category, e.g. 'edr', 'siem', 'iam'.")
    capability: str = Field(description="The capability verb.")
    capability_group: str = Field(description="Coarse grouping (read/query/pivot/…).")
    description: str = Field(description="Human-readable summary of the verb.")
    input_schema: dict[str, Any] = Field(
        default_factory=lambda: {"type": "object", "properties": {}},
        description="JSON-Schema for the verb's arguments.",
    )


class AgentToolsResponse(BaseModel):
    """Tenant-wide tool catalogue surfaced to the agent layer."""

    tools: list[AgentToolDescriptor]
    tool_count: int
    connector_count: int


class AlertInvestigateRequest(BaseModel):
    """Body from Alert Detail — camelCase ``alertId`` matches the web console."""

    alertId: str = Field(..., min_length=1, description="Alert UUID to investigate.")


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
    # Tier-2 Investigate preflight (IP pivot → case aggregation).
    caseId: str | None = None
    relatedAlertIds: list[str] | None = None
    pivot: dict[str, Any] | None = None
    # Mid-run progress mirrored from agents (recon|forensic|responder|report).
    stage: str | None = None


# ---------------------------------------------------------------------- helpers


_CAPABILITY_GROUP_LOOKUP: dict[str, str] = {
    "pull_alerts": "read",
    "pull_logs": "read",
    "pull_audit": "read",
    "pull_pcap": "read",
    "pull_file": "read",
    "query_logs": "query",
    "query_processes": "query",
    "pivot_user": "pivot",
    "pivot_host": "pivot",
    "pivot_ip": "pivot",
    "pivot_hash": "pivot",
    "pivot_domain": "pivot",
    "enrich_user": "enrich",
    "enrich_host": "enrich",
    "enrich_ioc": "enrich",
    "enrich_domain": "enrich",
    "enrich_vuln": "enrich",
    "enrich_asset": "enrich",
    "isolate_host": "contain",
    "unisolate_host": "contain",
    "kill_process": "contain",
    "quarantine_file": "contain",
    "block_hash": "contain",
    "block_domain": "contain",
    "block_user_signin": "remediate",
    "disable_user": "remediate",
    "revoke_session": "remediate",
    "reset_password": "remediate",
    "revoke_token": "remediate",
    "push_case": "ticket",
    "push_status": "ticket",
    "read_audit_trail": "audit",
}


def _capability_group_of(capability: str) -> str:
    return _CAPABILITY_GROUP_LOOKUP.get(capability, "unknown")


def _capability_descriptions(catalog_entry: dict[str, Any]) -> dict[str, str]:
    raw = catalog_entry.get("capabilities") or []
    out: dict[str, str] = {}
    for item in raw:
        if isinstance(item, dict):
            name = item.get("value") or item.get("name")
            if isinstance(name, str):
                desc = item.get("description")
                out[name] = desc if isinstance(desc, str) and desc else _default_description(name)
        elif isinstance(item, str):
            out[item] = _default_description(item)
    return out


def _default_description(capability: str) -> str:
    pretty = capability.replace("_", " ")
    return f"Invoke '{pretty}' on this connector instance."


def _validate_agents_path(path: str) -> str:
    if not isinstance(path, str) or not _SAFE_PROXY_PATH_RE.match(path) or ".." in path or path.startswith("//"):
        raise HTTPException(status_code=400, detail="invalid_request_path")
    return path


def _build_alert_summary(alert: Alert) -> str:
    parts = [alert.title]
    stored = get_stored_explanation(alert)
    meaning = stored.get("meaning") if isinstance(stored, dict) else None
    if isinstance(meaning, str) and meaning.strip():
        parts.append(meaning.strip()[:800])
    elif alert.description:
        parts.append(alert.description)
    elif alert.narrative:
        parts.append(alert.narrative)
    head = " — ".join(parts[:2])
    return f"[{alert.severity}] {head}"


def _build_raw_alert(alert: Alert) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": str(alert.id),
        "title": alert.title,
        "description": alert.description,
        "severity": alert.severity,
        "status": alert.status,
        "category": alert.category,
        "mitre_tactics": alert.mitre_tactics or [],
        "mitre_techniques": alert.mitre_techniques or [],
        "connector_type": alert.connector_type,
        "connector_id": str(alert.connector_id) if alert.connector_id else None,
        "rule_id": alert.rule_id,
        "rule_name": alert.rule_name,
        "narrative": alert.narrative,
        "affected_ips": alert.affected_ips or [],
        "affected_hosts": alert.affected_hosts or [],
        "affected_users": alert.affected_users or [],
        "raw_event": alert.raw_event or {},
        # Curated LLM evidence payload (migration 061). Top-level so the agents'
        # ``extract_llm_payload`` finds it on its first check instead of walking
        # raw_event -> raw_data -> raw_event.
        "llm_payload": alert.llm_payload or None,
    }
    explanation = explanation_for_agents(alert)
    if explanation:
        payload["contextual_explanation"] = explanation
        steps = explanation.get("suggested_next_steps") or []
        if steps:
            payload["suggested_next_steps"] = steps
    return payload


def _entity_snapshot_for_explain(alert: Alert) -> dict[str, Any]:
    return {
        "title": alert.title,
        "description": alert.description,
        "severity": alert.severity,
        "status": alert.status,
        "source": alert.connector_type,
        "rule_id": alert.rule_id,
        "rule_name": alert.rule_name,
        "narrative": alert.narrative,
        "mitre_techniques": alert.mitre_techniques or [],
        "affected_hosts": alert.affected_hosts or [],
        "affected_ips": alert.affected_ips or [],
        "affected_users": alert.affected_users or [],
        "tags": alert.tags or [],
    }


async def _ensure_contextual_explanation(
    db: DBSession,
    alert: Alert,
    *,
    tenant_id: UUID,
) -> Alert:
    """Reuse a stored Explain result, or generate one before Investigate.

    Best-effort: a failed/timeout explain must never block investigation.
    """
    if get_stored_explanation(alert):
        return alert
    url = f"{_AGENTS_URL}/api/v1/contextual/action"
    body = {
        "page": "alerts",
        "action": "explain",
        "entity_id": str(alert.id),
        "entity": _entity_snapshot_for_explain(alert),
    }
    try:
        async with httpx.AsyncClient(timeout=_EXPLAIN_TIMEOUT_SECONDS) as client:
            resp = await client.post(url, json=body, headers=_tenant_headers(tenant_id))
    except Exception:  # noqa: BLE001 — investigate must continue
        logger.warning(
            "agents.explain_preflight_failed alert_id=%s",
            str(alert.id).replace("\r", "").replace("\n", " ")[:64],
            exc_info=True,
        )
        return alert
    if resp.status_code >= 400:
        logger.warning(
            "agents.explain_preflight_rejected alert_id=%s status=%s",
            str(alert.id).replace("\r", "").replace("\n", " ")[:64],
            resp.status_code,
        )
        return alert
    try:
        data = resp.json()
    except ValueError:
        return alert
    markdown = data.get("content") if isinstance(data, dict) else None
    if not isinstance(markdown, str) or not markdown.strip():
        return alert
    record = build_explanation_record(
        markdown,
        model=str(data.get("model") or "") or None,
        source="investigate_preflight",
    )
    from sqlalchemy import update

    new_enrichment = merge_explanation_into_enrichment(alert.enrichment_data, record)
    values: dict[str, Any] = {"enrichment_data": new_enrichment}
    # Seed ai_summary from "What this alert means" when empty — powers case report.
    if not (alert.ai_summary or "").strip() and record.get("meaning"):
        values["ai_summary"] = str(record["meaning"])[:2_000]
    await db.execute(
        update(Alert).where(Alert.id == alert.id, Alert.tenant_id == tenant_id).values(**values)
    )
    await db.commit()
    await db.refresh(alert)
    return alert


# -------------------------------------------------------------------- endpoints


@router.get("/tools", response_model=AgentToolsResponse)
async def list_agent_tools(
    current_user: Annotated[AuthUser, Depends(require_permission("connectors:read"))],
    db: DBSession,
) -> AgentToolsResponse:
    """Return the agent's allowed tool surface for this tenant."""
    result = await db.execute(
        select(Connector).where(
            Connector.tenant_id == current_user.tenant_id,
            Connector.is_enabled.is_(True),
        )
    )
    instances = list(result.scalars().all())
    if not instances:
        return AgentToolsResponse(tools=[], tool_count=0, connector_count=0)

    catalog = await _fetch_catalog()
    catalog_by_type: dict[str, dict[str, Any]] = {
        entry["connector_id"]: entry for entry in catalog if isinstance(entry, dict) and isinstance(entry.get("connector_id"), str)
    }

    tools: list[AgentToolDescriptor] = []
    contributing_instances = 0

    for inst in instances:
        catalog_entry = catalog_by_type.get(inst.connector_type)
        if catalog_entry is None:
            logger.info(
                "agents.tools.skip_orphan tenant_id=%s connector_id=%s connector_type=%s",
                current_user.tenant_id,
                inst.id,
                _safe_log_val(inst.connector_type),
            )
            continue

        declared_descriptions = _capability_descriptions(catalog_entry)
        declared_set = set(declared_descriptions.keys())

        if inst.allowed_capabilities is None:
            effective: list[str] = sorted(declared_set)
        else:
            allowed_set = {str(c) for c in inst.allowed_capabilities}
            effective = sorted(allowed_set & declared_set)

        if not effective:
            continue
        contributing_instances += 1

        category = catalog_entry.get("category") or getattr(inst, "category", None) or "uncategorized"
        connector_id_str = str(inst.id)

        for cap in effective:
            tools.append(
                AgentToolDescriptor(
                    name=f"{connector_id_str}.{cap}",
                    connector_id=connector_id_str,
                    connector_type=inst.connector_type,
                    connector_name=inst.name,
                    category=category,
                    capability=cap,
                    capability_group=_capability_group_of(cap),
                    description=declared_descriptions[cap],
                ),
            )

    tools.sort(key=lambda t: (t.connector_name.lower(), t.capability))
    logger.info(
        "agents.tools.served tenant_id=%s instances=%d tools=%d",
        current_user.tenant_id,
        contributing_instances,
        len(tools),
    )
    return AgentToolsResponse(
        tools=tools,
        tool_count=len(tools),
        connector_count=contributing_instances,
    )


@router.post("/investigate", response_model=AgentInvestigationOut)
async def investigate_alert(
    body: AlertInvestigateRequest,
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    db: DBSession,
    idempotency_key: Annotated[UUID | None, Header(alias="X-Idempotency-Key")] = None,
    immediate: Annotated[bool, Header(alias="X-Investigation-Immediate")] = False,
) -> AgentInvestigationOut:
    """Run AI Investigation on an alert (Alert Detail → Start AI Investigation)."""
    try:
        alert_uuid = UUID(body.alertId.strip())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="alertId must be a UUID") from exc

    from sqlalchemy import update

    from app.services.funnel_stages import INVESTIGATING

    result = await db.execute(
        select(Alert).where(Alert.id == alert_uuid, Alert.tenant_id == current_user.tenant_id)
    )
    alert = result.scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    approval = investigation_approval(current_user, "alert", alert.id, idempotency_key, immediate)
    await db.execute(
        update(Alert)
        .where(Alert.id == alert.id, Alert.tenant_id == current_user.tenant_id)
        .values(funnel_stage=INVESTIGATING)
    )
    await db.commit()
    await db.refresh(alert)

    # Ground Investigate in the same Ambient Copilot explanation the operator
    # sees on "Explain this alert" (generate once if missing).
    if not approval:
        alert = await _ensure_contextual_explanation(
            db, alert, tenant_id=current_user.tenant_id
        )

    # Tier-2 Runbook step: resolve src/dest IP → 24h related alerts → one Case.
    from app.services.tier2_ip_pivot import run_tier2_investigate_preflight

    pivot_result, related_summaries = await run_tier2_investigate_preflight(
        db, alert=alert, tenant_id=current_user.tenant_id, hours=24
    )
    await db.refresh(alert)

    raw_alert = _build_raw_alert(alert)
    raw_alert["tier2_ip_pivot"] = pivot_result.to_dict()
    raw_alert["related_alerts"] = related_summaries
    if pivot_result.case_id:
        raw_alert["case_id"] = pivot_result.case_id

    summary = _build_alert_summary(alert)
    if pivot_result.dest_ips or pivot_result.src_ips:
        summary = (
            f"{summary}\n"
            f"[Tier-2] src_ip={', '.join(pivot_result.src_ips) or '—'}; "
            f"dest_ip={', '.join(pivot_result.dest_ips) or '—'}; "
            f"related_24h={max(0, len(pivot_result.related_alert_ids) - 1)}; "
            f"case={pivot_result.case_id or '—'}"
        )

    path = _validate_agents_path("/api/v1/agents/investigate")
    payload = {
        "alertId": str(alert.id),
        "alert_summary": summary,
        "raw_alert": raw_alert,
        "tenant_id": str(current_user.tenant_id),
        # When Tier-2 opened/extended a case, investigate against that case so
        # the agent pulls all linked alerts via fetch_related_alerts.
        "case_id": pivot_result.case_id,
    }
    url = f"{_AGENTS_URL}{path}"
    # Agents returns status=running immediately; the console polls
    # GET /investigations/{id}. Keep this proxy snappy so Next.js never 500s.
    try:
        async with httpx.AsyncClient(timeout=_INVESTIGATE_TIMEOUT_SECONDS) as client:
            resp = await client.post(url, json=payload, headers=_tenant_headers(
                current_user.tenant_id,
                tkg_alert=alert.id if current_user.explicit_workspace else None,
                idempotency_key=idempotency_key, approval=approval,
            ))
    except httpx.HTTPError as exc:
        logger.exception("agents.investigate.proxy_failed alert_id=%s", alert.id)
        raise HTTPException(status_code=503, detail="Agents service unavailable") from exc

    if resp.status_code >= 400:
        raise HTTPException(status_code=resp.status_code, detail="Agents investigation request failed")

    out = AgentInvestigationOut.model_validate(resp.json())
    if out.pivot is None and idempotency_key is None:
        out.caseId = pivot_result.case_id
        out.relatedAlertIds = pivot_result.related_alert_ids
        out.pivot = pivot_result.to_dict()
    return out


@router.get("/investigations/{run_id}", response_model=AgentInvestigationOut)
async def get_alert_investigation(
    run_id: str,
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    db: DBSession,
) -> AgentInvestigationOut:
    """Poll a previously started alert investigation via the agents service."""
    safe_run_id = re.sub(r"[^A-Za-z0-9_\-]", "", run_id)
    if not safe_run_id:
        raise HTTPException(status_code=422, detail="invalid run_id")
    path = _validate_agents_path(f"/api/v1/agents/investigations/{safe_run_id}")
    url = f"{_AGENTS_URL}{path}"
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.get(url, headers=_tenant_headers(current_user.tenant_id))
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=503, detail=f"Agents service unavailable: {exc}") from exc
    if resp.status_code >= 400:
        raise HTTPException(status_code=resp.status_code, detail="Agents investigation status unavailable")
    out = AgentInvestigationOut.model_validate(resp.json())
    # Advance funnel stage once the background run finishes.
    if out.status in {"completed", "failed", "cancelled"} and out.alertId:
        from sqlalchemy import update

        from app.services.funnel_stages import INVESTIGATING, READY_FOR_JIRA, TRIAGED

        try:
            alert_uuid = UUID(out.alertId.strip())
        except ValueError:
            return out
        result = await db.execute(
            select(Alert).where(Alert.id == alert_uuid, Alert.tenant_id == current_user.tenant_id)
        )
        alert = result.scalar_one_or_none()
        if alert is None:
            return out
        next_stage = (
            READY_FOR_JIRA
            if out.status == "completed"
            and (alert.case_id or (alert.disposition or "") in {"true_positive", "escalate", "likely_tp"})
            else (TRIAGED if out.status in ("failed", "cancelled") else INVESTIGATING)
        )
        await db.execute(
            update(Alert)
            .where(Alert.id == alert.id, Alert.tenant_id == current_user.tenant_id)
            .values(funnel_stage=next_stage)
        )
        await db.commit()
    return out


@router.post("/investigations/{run_id}/cancel")
async def cancel_investigation(
    run_id: UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:write"))],
    db: DBSession,
) -> dict[str, str]:
    """Cancel a coordinated workspace run. Require write access to both launch surfaces."""
    await current_user.require_permission_db("cases:write", db)
    proof = investigation_approval(current_user, "cancel", run_id)
    if not proof:
        raise HTTPException(404, "Coordinator disabled")
    path = _validate_agents_path(f"/api/v1/investigations/{run_id}/cancel")
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.post(
                f"{_AGENTS_URL}{path}", headers=_tenant_headers(current_user.tenant_id) | proof
            )
    except httpx.HTTPError as exc:
        raise HTTPException(503, "Agents service unavailable") from exc
    if response.status_code != 200:
        raise HTTPException(response.status_code, "Cancellation unavailable")
    return {"run_id": str(run_id), "status": "cancelled"}
