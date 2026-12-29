"""Read-only, workspace-scoped delivery and investigation history for analysts."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, StringConstraints, ValidationError, computed_field
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import select, text

from app.api.v1.deps import AuthUser
from app.db.rls import TenantDBSession
from app.models.investigation import InvestigationEvent

from .investigations import _fetch_run

router = APIRouter(tags=["tkg-knowledge"])
Resource = Literal["case", "alert"]
Short = Annotated[str, StringConstraints(max_length=90)]


class InvestigationPollingSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AISOC_INVESTIGATION_POLL_", env_ignore_empty=True)
    interval_ms: int = Field(4000, ge=1000, le=30000)
    slow_interval_ms: int = Field(15000, ge=5000, le=120000)
    slow_after_ms: int = Field(300000, ge=30000, le=1800000)

    @property
    def effective_slow_interval_ms(self) -> int:
        return max(self.interval_ms, self.slow_interval_ms)


@router.get("/investigation-polling-settings")
async def investigation_polling_settings(user: AuthUser) -> dict[str, int]:
    if not user.explicit_workspace:
        raise HTTPException(403, "Select an authorized workspace")
    try:
        settings = InvestigationPollingSettings()
    except ValidationError:
        raise HTTPException(503, "Investigation polling configuration is invalid") from None
    return {**settings.model_dump(), "slow_interval_ms": settings.effective_slow_interval_ms}


class PipelineRow(BaseModel):
    alert_id: UUID
    binding_id: UUID
    state: Short
    attempts: int | None = None
    receipt_status: Short | None = None
    error_code: Short | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None


class Coverage(BaseModel):
    alerts: int
    eligible_alerts: int
    missing_deliveries: int = 0
    derived_delivery_counts: dict[str, int] = Field(default_factory=dict)
    derived_diagnostics: dict[str, dict[str, int]] = Field(default_factory=dict)
    case_revision_counts: dict[str, int] = Field(default_factory=dict)
    unrouted_case_alerts: int = 0
    configured_bindings: int
    enabled_bindings: int
    covered_bindings: int
    delivery_counts: dict[str, int]
    accepted_receipts: int
    recoverable_receipts: int
    last_materialized: datetime | None = Field(
        None, description="Legacy name for the latest update among currently bound eligible rows.",
    )
    pipeline: list[PipelineRow] = Field(default_factory=list, max_length=50)
    last_updated: datetime | None


    @computed_field
    @property
    def last_bound_delivery_updated_at(self) -> datetime | None:
        """Latest row update for a currently bound eligible delivery."""
        return self.last_materialized

class BoundEntity(BaseModel):
    id: UUID
    kb_id: UUID


class Reference(BaseModel):
    document_id: UUID
    chunk_id: UUID


class Candidate(Reference):
    kb_id: UUID


class HistoricalFact(BoundEntity):
    root_id: UUID | None = None
    other_id: UUID | None = None
    direction: Literal["in", "out"] | None = None
    predicate_key: Short | None = None
    other_type: Short | None = None
    valid_from: Short | None = None
    valid_to: Short | None = None
    recorded_at: Short | None = None
    knowledge_time: Short | None = None
    contested: bool = False
    stale: bool = False
    inferred: bool = False
    sources: list[Reference] = Field(default_factory=list, max_length=5)


class ToolOutcome(BaseModel):
    tool: Short
    status: Short
    seed_id: Short | None = None
    duration_ms: int | None = None
    failure_category: Short | None = None
    fact_count: int
    truncated: bool


class HistoricalClaim(BaseModel):
    claim: str = Field(max_length=420)
    citations: list[Short] = Field(min_length=1, max_length=5)
    status: Literal["requires_analyst_review"]


class History(BaseModel):
    profile: Literal["standard", "deep_case"] | None = None
    historical_status: Short | None = None
    stop_reason: Short | None = None
    coverage: dict[Short, int | bool | None] = Field(default_factory=dict, max_length=20)
    limits: dict[Short, int] = Field(default_factory=dict, max_length=8)
    tool_calls: int | None = None
    tool_requests: int | None = None
    llm_calls: int | None = None
    provider_calls: int | None = None
    planner_attempts: int | None = None
    planner_failure: Short | None = None
    preflight_tool_calls: int | None = None
    assessment_status: Short | None = None
    admitted_tokens: int | None = None
    reported_tokens: int | None = None
    reported_calls: int | None = None
    reported_input_tokens: int | None = None
    reported_output_tokens: int | None = None
    reported_cost_usd: float | None = None
    cost_ceiling_usd: float | None = None
    unknown_input_usd_per_1k: float | None = None
    unknown_output_usd_per_1k: float | None = None
    reserved_tokens_charged: int | None = None
    estimated_cost_usd: float | None = None
    tools: list[ToolOutcome] = Field(default_factory=list, max_length=25)
    facts: list[HistoricalFact] = Field(default_factory=list, max_length=30)
    entities: list[BoundEntity] = Field(default_factory=list, max_length=25)
    candidates: list[Candidate] = Field(default_factory=list, max_length=15)
    claims: list[HistoricalClaim] = Field(default_factory=list, max_length=8)
    truncated: bool = False


class RunHistory(BaseModel):
    run_id: UUID
    history_state: Literal["available", "pending", "unavailable", "absent"]
    run_status: str
    started_at: datetime
    history: History | None = None


def _permit(user, kind: Resource):
    if not user.explicit_workspace:
        raise HTTPException(403, "Select an authorized workspace")
    user.require_permission("cases:read" if kind == "case" else "alerts:read")


async def _require_owner(db, tenant, kind: Resource, resource_id):
    query = {
        "case": "SELECT 1 FROM aisoc_cases WHERE id=:id AND tenant_id=:tenant",
        "alert": "SELECT 1 FROM alerts WHERE id=:id AND tenant_id=:tenant",
    }[kind]
    if not (await db.execute(text(query), {"id": resource_id, "tenant": tenant})).scalar_one_or_none():
        raise HTTPException(404, "Resource not found")


_MEMBERS = {
    "case": """SELECT a.id,a.connector_id,a.connector_type FROM alerts a
        JOIN aisoc_cases c ON c.id=:id AND c.tenant_id=a.tenant_id
        WHERE a.tenant_id=:tenant AND (a.case_id=c.id OR (a.case_id IS NULL AND a.id=ANY(c.alert_ids)))""",
    "alert": "SELECT id,connector_id,connector_type FROM alerts WHERE id=:id AND tenant_id=:tenant",
}


async def _coverage(db, user, kind: Resource, resource_id):
    _permit(user, kind)
    tenant = user.tenant_id
    await _require_owner(db, tenant, kind, resource_id)
    derived_scope = {
        "case": """(d.record_kind='case_record' AND d.record_id=:id) OR
                    (d.record_kind='triage_decision' AND EXISTS
                        (SELECT 1 FROM members m WHERE d.required_alert_ids @> ARRAY[m.id]))""",
        "alert": "d.record_kind='triage_decision' AND d.required_alert_ids @> ARRAY[CAST(:id AS uuid)]",
    }[kind]
    record_kind = "case_record" if kind == "case" else "triage_decision"
    unrouted = """(SELECT count(*) FROM members m WHERE NOT EXISTS (
        SELECT 1 FROM workspace_tkg_bindings b WHERE b.tenant_id=:tenant AND b.enabled AND b.derived_knowledge
        AND b.source_system='splunk' AND m.connector_type='splunk' AND b.connector_id=m.connector_id
    ))""" if kind == "case" else "0"
    case_revisions = (
        "SELECT state,count(*) AS n FROM tkg_case_delivery_coverage(:tenant,:id) GROUP BY state"
        if kind == "case" else "SELECT NULL::text AS state,0 AS n WHERE false"
    )
    result = await db.execute(text(f"""
        WITH members AS ({_MEMBERS[kind]}),
        owned_bindings AS (
            SELECT id,connector_id,auto_ingest FROM workspace_tkg_bindings
            WHERE tenant_id=:tenant AND enabled AND source_system='splunk'
        ), eligible AS (
            SELECT m.id AS alert_id,b.id AS binding_id FROM members m
            JOIN owned_bindings b ON b.connector_id=m.connector_id
            WHERE m.connector_type='splunk' AND b.auto_ingest
        ), deliveries AS (
            SELECT d.alert_row_id,d.binding_id,d.state,d.updated_at,d.created_at,d.attempts,d.receipt_id,d.receipt_delivery_state,
                CASE WHEN d.receipt_status IN ('submitted','accepted','duplicate','failed','quarantined','materialized','reconciled') THEN d.receipt_status END AS receipt_status,
                CASE WHEN d.error_code IN ('preview_http_422','ingest_http_422','http_422','invalid_receipt',
                    'attempts_exhausted','unsupported_profile','malformed_json','missing_source_identity',
                    'missing_or_invalid_source_time','no_event_information','preview_scope_or_identity_mismatch')
                    THEN d.error_code WHEN d.error_code IS NOT NULL THEN 'delivery_error' END AS error_code
            FROM tkg_alert_deliveries d JOIN eligible e ON (e.alert_id,e.binding_id)=(d.alert_row_id,d.binding_id)
            WHERE d.tenant_id=:tenant
        ), sample AS (
            SELECT e.alert_id,e.binding_id,coalesce(d.state,'missing') AS state,d.attempts,d.receipt_status,
                   d.error_code,d.created_at,d.updated_at
            FROM eligible e LEFT JOIN deliveries d ON (d.alert_row_id,d.binding_id)=(e.alert_id,e.binding_id)
            ORDER BY d.updated_at DESC NULLS LAST,e.alert_id,e.binding_id LIMIT 50
        ), totals AS (SELECT state,count(*) AS n FROM deliveries GROUP BY state),
        derived_revisions AS (
            SELECT d.id,d.record_kind,d.state,b.enabled,
                dense_rank() OVER (PARTITION BY d.binding_id,d.record_kind,d.record_id ORDER BY d.observed_at DESC) AS age
            FROM tkg_knowledge_deliveries d
            JOIN workspace_tkg_bindings b ON (b.id,b.tenant_id)=(d.binding_id,d.tenant_id)
            WHERE d.tenant_id=:tenant AND ({derived_scope})
        ), derived_totals AS (
            SELECT state,count(*) AS n FROM derived_revisions WHERE age=1 AND enabled
              AND record_kind='{record_kind}' GROUP BY state
        ), kind_totals AS (
            SELECT record_kind,state,count(*) AS n FROM derived_revisions WHERE age=1 GROUP BY record_kind,state
        ), blockers AS (
            SELECT d.record_kind,why.reason FROM derived_revisions d
            CROSS JOIN LATERAL tkg_derived_delivery_blockers(:tenant,d.id) why WHERE d.age=1
        ), diagnostics AS (
            SELECT record_kind,jsonb_object_agg(reason,n) AS counts FROM (
                SELECT record_kind,reason,count(*) AS n FROM blockers GROUP BY record_kind,reason
                UNION ALL SELECT record_kind,state,n FROM kind_totals
            ) totals GROUP BY record_kind
        ), revisions AS ({case_revisions})
        SELECT (SELECT count(*) FROM members) AS alerts,
            (SELECT count(DISTINCT alert_id) FROM eligible) AS eligible_alerts,
            (SELECT count(*) FROM eligible e WHERE NOT EXISTS (
                SELECT 1 FROM deliveries d WHERE (d.alert_row_id,d.binding_id)=(e.alert_id,e.binding_id)
            )) AS missing_deliveries,
            (SELECT count(*) FROM workspace_tkg_bindings WHERE tenant_id=:tenant AND source_system='splunk') AS configured_bindings,
            (SELECT count(*) FROM owned_bindings) AS enabled_bindings,
            (SELECT count(DISTINCT binding_id) FROM eligible) AS covered_bindings,
            {unrouted} AS unrouted_case_alerts,
            coalesce((SELECT jsonb_object_agg(record_kind,counts) FROM diagnostics),'{{}}'::jsonb) AS derived_diagnostics,
            coalesce((SELECT jsonb_object_agg(state,n) FROM revisions),'{{}}'::jsonb) AS case_revision_counts,
            coalesce((SELECT jsonb_object_agg(state,n) FROM derived_totals),'{{}}'::jsonb) AS derived_delivery_counts,
            coalesce((SELECT jsonb_object_agg(state,n) FROM totals),'{{}}'::jsonb) AS delivery_counts,
            (SELECT count(*) FROM deliveries WHERE receipt_id IS NOT NULL) AS accepted_receipts,
            (SELECT count(*) FROM deliveries WHERE state='pending_materialization'
              AND receipt_delivery_state IN ('failed_recoverable','retryable_failure')) AS recoverable_receipts,
            (SELECT max(updated_at) FROM deliveries WHERE state='bound') AS last_materialized,
            coalesce((SELECT jsonb_agg(to_jsonb(sample) ORDER BY updated_at DESC NULLS LAST,alert_id,binding_id) FROM sample),'[]'::jsonb) AS pipeline,
            (SELECT max(updated_at) FROM deliveries) AS last_updated
    """), {"tenant": tenant, "id": resource_id})
    return Coverage.model_validate(dict(result.mappings().one()))


@router.get("/cases/{resource_id}/tkg-coverage", response_model=Coverage)
async def case_coverage(resource_id: UUID, db: TenantDBSession, user: AuthUser) -> Coverage:
    return await _coverage(db, user, "case", resource_id)


@router.get("/alerts/{resource_id}/tkg-coverage", response_model=Coverage)
async def alert_coverage(resource_id: UUID, db: TenantDBSession, user: AuthUser) -> Coverage:
    return await _coverage(db, user, "alert", resource_id)


@router.get("/investigations/{run_id}/tkg-history", response_model=RunHistory)
async def run_history(run_id: UUID, resource_id: UUID, kind: Resource, db: TenantDBSession, user: AuthUser) -> RunHistory:
    _permit(user, kind)
    tenant = user.tenant_id
    await _require_owner(db, tenant, kind, resource_id)
    run = await _fetch_run(db, run_id, tenant)
    if kind == "case" and run.case_id != resource_id:
        raise HTTPException(404, "Investigation run not found")
    result = await db.execute(select(InvestigationEvent.payload["tkg_history_v1"]).where(
        InvestigationEvent.run_id == run_id, InvestigationEvent.tenant_id == tenant,
        InvestigationEvent.payload.op("?")("tkg_history_v1"),
        InvestigationEvent.kind == "recon", InvestigationEvent.agent == "ReconAgent",
    ).order_by(InvestigationEvent.seq.desc()).limit(1))
    entry = result.scalar_one_or_none()
    history = None
    state = "pending" if run.status in {"running", "pending"} else "absent"
    if isinstance(entry, dict):
        if entry.get("resource_kind") != kind or entry.get("resource_id") != str(resource_id):
            raise HTTPException(404, "Investigation run not found")
        try:
            history = History.model_validate(entry.get("history"))
            state = "available"
        except ValidationError:
            state = "unavailable"
    else:
        raw = getattr(run, "raw_alert", None) or {}
        alert_matches = isinstance(raw, dict) and str(resource_id) in (raw.get("id"), raw.get("alert_id"))
        if kind == "alert" and run.case_id != resource_id and not alert_matches:
            raise HTTPException(404, "Investigation run not found")
        if entry is not None:
            state = "unavailable"
    return RunHistory(run_id=run.id, run_status=run.status, history_state=state, started_at=run.started_at, history=history)
