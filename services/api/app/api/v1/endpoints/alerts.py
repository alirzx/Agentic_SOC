"""Alert management endpoints."""

import logging
import re
import uuid
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, status
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, computed_field
from sqlalchemy import String, and_, cast, func, or_, select, update
from sqlalchemy.exc import IntegrityError

from app.api.v1.deps import AuthUser, DBSession, require_permission
from app.db.rls import TenantDBSession
from app.models.alert import Alert
from app.models.case import Case
from app.models.connector import Connector
from app.services.alert_queue import (
    AlertAlreadyClaimedError,
    AlertNotFoundError,
    QueueResponse,
    build_queue,
    claim_alert,
)
from app.services.alert_rail import (
    MiniTimelineEvent,
    RecommendedAction,
    RelatedEntity,
    build_rail_envelope,
)
from app.services.event_sanitiser import (
    SubmitPayloadTooLarge,
    sanitise_event_batch,
)
from app.services.narrative_loader import build_narrative
from app.services.narrative_projection import project_alert_to_narrative_inputs
from app.services.runbook.emitters import emit_alert_escalation, emit_alert_update_events
from app.services.runbook.materialize import materialize_alert_provenance
from app.workers.rule_evaluator import evaluate_alert
from app.services.splunk_notable import (
    hydrate_alert_for_detail,
    iocs_from_raw,
    mitre_attack_rows,
)
from app.services.timestamp_bounds import coerce_with_bounds, now_utc

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/alerts", tags=["alerts"])

# ─── idempotency-key validation ─────────────────────────────────────────────
# Per RFC draft "The Idempotency-Key HTTP Header Field", clients pick an
# opaque key. We restrict the alphabet so the key can be stored as TEXT
# without breaking the DB column (128 chars, ASCII-safe, no whitespace).
# Anything else is a 400 — better to reject early than mint a partial
# row that can't be looked up on retry.
_IDEMPOTENCY_KEY_RE = re.compile(r"^[A-Za-z0-9._:\-]{8,128}$")


def _log_safe(value: str | None) -> str | None:
    """Strip CR/LF from a user-supplied string before it enters a log record.

    The idempotency key and ``connector_type`` are validated upstream
    (regex / Pydantic) and cannot in practice contain newlines, but static
    analysis (CodeQL ``py/log-injection``) does not recognise the regex as
    a sanitiser. This helper makes the cleansing explicit so the taint
    tracker treats the value as safe, while remaining a no-op for any
    well-formed input.
    """
    if value is None:
        return None
    return value.replace("\r", "").replace("\n", " ")


class AlertResponse(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    title: str
    description: str | None
    severity: str
    status: str
    priority: int
    category: str | None
    mitre_tactics: list
    mitre_techniques: list
    connector_type: str | None
    # Instance provenance — ``connector_id`` is the UUID written by fusion;
    # ``connector_name`` is the operator-facing instance label (e.g.
    # "Splunk SIEM 107 payload") joined from ``connectors.name``. ``source``
    # is the display string the console already renders; prefer the instance
    # name so two Splunk instances are distinguishable.
    connector_id: uuid.UUID | None = None
    connector_name: str | None = None
    source: str | None = None
    rule_name: str | None = None
    rule_title: str | None = None
    ai_score: float | None
    ai_summary: str | None
    ai_recommendations: list
    # Fusion confidence (W3). `confidence` is an integer 0-100; the band is
    # carried in `confidence_label` (high/medium/low) and the contributing
    # factors in `confidence_rationale`. All three can be NULL for legacy
    # alerts created before the fusion service emitted confidence.
    confidence: int | None = None
    confidence_label: str | None = None
    confidence_rationale: list | None = None
    disposition: str | None = None
    funnel_stage: str | None = "ingested"
    affected_ips: list
    affected_hosts: list
    affected_users: list
    case_id: uuid.UUID | None
    tags: list
    event_time: datetime
    first_seen: datetime
    last_seen: datetime
    snoozed_until: datetime | None = None
    snoozed_by_id: uuid.UUID | None = None
    created_at: datetime
    updated_at: datetime
    # Alerts work-queue row additions (derived at read time, no schema change).
    canonical_alert_id: uuid.UUID | None = None
    occurrence_count: int | None = None
    context: dict | None = None
    dup_summary: dict | None = None
    resolved_by_type: str | None = None
    ai_verdict: dict | None = None
    case_title: str | None = None
    case_number: str | None = None

    model_config = {"from_attributes": True}


def _alert_source_label(
    *,
    connector_name: str | None,
    connector_type: str | None,
) -> str:
    """Human-facing origin label for list/detail/workbench rows."""
    name = (connector_name or "").strip()
    if name:
        return name
    ctype = (connector_type or "").strip()
    if not ctype:
        return "unknown"
    # Collapse accidental "splunk splunk" product-label duplicates.
    parts = ctype.split()
    if len(parts) == 2 and parts[0].lower() == parts[1].lower():
        return parts[0]
    return ctype


async def _connector_names_by_id(
    db: TenantDBSession | DBSession,
    connector_ids: set[uuid.UUID],
) -> dict[uuid.UUID, str]:
    if not connector_ids:
        return {}
    result = await db.execute(
        select(Connector.id, Connector.name).where(Connector.id.in_(connector_ids))
    )
    return {row.id: row.name for row in result.all()}


def _to_alert_response(
    alert: Alert,
    connector_names: dict[uuid.UUID, str] | None = None,
) -> AlertResponse:
    names = connector_names or {}
    connector_name = names.get(alert.connector_id) if alert.connector_id else None
    payload = AlertResponse.model_validate(alert)
    llm_payload = alert.llm_payload if isinstance(alert.llm_payload, dict) else {}
    rule_payload = llm_payload.get("rule") if isinstance(llm_payload.get("rule"), dict) else {}
    rule_title = rule_payload.get("title") or rule_payload.get("title_template")
    from app.services.alert_views import (
        derive_ai_verdict,
        derive_context,
        derive_resolved_by,
    )

    return payload.model_copy(
        update={
            "connector_id": alert.connector_id,
            "connector_name": connector_name,
            "rule_name": alert.rule_name,
            "rule_title": str(rule_title).strip() if rule_title else None,
            "source": _alert_source_label(
                connector_name=connector_name,
                connector_type=alert.connector_type,
            ),
            "occurrence_count": int(getattr(alert, "occurrence_count", 1) or 1),
            "context": derive_context(alert),
            "resolved_by_type": derive_resolved_by(alert),
            "ai_verdict": derive_ai_verdict(alert),
        }
    )


async def _alert_responses(
    db: TenantDBSession | DBSession,
    alerts: list[Alert],
    *,
    include_dup_summaries: bool = False,
) -> list[AlertResponse]:
    connector_ids = {a.connector_id for a in alerts if a.connector_id is not None}
    names = await _connector_names_by_id(db, connector_ids)
    responses = [_to_alert_response(a, names) for a in alerts]

    # Case title/number for the "In cases" rows (short id + readable title).
    case_ids = {a.case_id for a in alerts if getattr(a, "case_id", None) is not None}
    if case_ids:
        rows = (
            await db.execute(
                select(Case.id, Case.case_number, Case.title).where(
                    Case.id.in_(case_ids)
                )
            )
        ).all()
        case_map = {row[0]: (row[1], row[2]) for row in rows}
        if case_map:
            updated_cases = []
            for response in responses:
                meta = case_map.get(getattr(response, "case_id", None))
                if meta:
                    updated_cases.append(
                        response.model_copy(
                            update={"case_number": meta[0], "case_title": meta[1]}
                        )
                    )
                else:
                    updated_cases.append(response)
            responses = updated_cases

    # Resolve technique names from the MITRE catalog only when a row actually
    # carries technique IDs (keeps legacy list calls at two queries).
    technique_ids: list[str] = []
    for alert in alerts:
        for tid in getattr(alert, "mitre_techniques", None) or []:
            text_id = str(tid.get("technique_id") if isinstance(tid, dict) else tid).strip().upper()
            if text_id and text_id not in technique_ids:
                technique_ids.append(text_id)
    technique_names: dict[str, str] = {}
    if technique_ids:
        from app.services.alert_views import (
            derive_context,
            technique_names_for_ids,
        )

        technique_names = await technique_names_for_ids(db, technique_ids)
        if technique_names:
            updated = []
            for alert, response in zip(alerts, responses, strict=False):
                updated.append(
                    response.model_copy(
                        update={"context": derive_context(alert, technique_names)}
                    )
                )
            responses = updated

    if include_dup_summaries and alerts:
        tenant_id = alerts[0].tenant_id
        from app.services.alert_views import attach_dup_summaries

        summaries = await attach_dup_summaries(db, tenant_id, alerts)
        if summaries:
            responses = [
                response.model_copy(
                    update={
                        "dup_summary": summaries.get(response.id),
                    }
                )
                if summaries.get(response.id)
                else response
                for response in responses
            ]

    return responses


async def _single_alert_response(
    db: TenantDBSession | DBSession,
    alert: Alert,
) -> AlertResponse:
    responses = await _alert_responses(db, [alert])
    return responses[0]


class AlertDetailResponse(AlertResponse):
    """Alert response enriched with everything the Investigation Rail needs.

    The list endpoint stays on the smaller :class:`AlertResponse` shape
    to keep paginated payloads light. The detail endpoint promotes to
    this enriched shape so the rail renders without extra round-trips:

    * ``narrative`` — deterministic correlation prose. Cached on the
      ``Alert`` row by the fusion service; lazily filled by the
      endpoint when missing (legacy rows). Always a string by the
      time it leaves the API.
    * ``related_entities`` — pivotable entities grouped by
      principal / network / workflow / tenant.
    * ``mini_timeline`` — up to ``MAX_TIMELINE_EVENTS`` recent events
      merged from the case timeline and the audit log.
    * ``recommended_actions`` — normalised structured actions from
      the ResponderAgent (or the legacy list-of-strings shape).
    """

    narrative: str | None = None
    related_entities: list[RelatedEntity] = []
    mini_timeline: list[MiniTimelineEvent] = []
    recommended_actions: list[RecommendedAction] = []
    raw_event: dict = {}
    # Curated LLM evidence payload written by fusion at promote time (migration
    # 061). Carried on the detail shape only: it is large and only the
    # alert workbench / agent handoff needs it.
    llm_payload: dict | None = None
    iocs: list[dict] = []
    mitre_attack: list[dict] = []
    source_ref: str | None = None
    risk_score: int | None = None
    # Ambient Copilot "Explain this alert" — persisted for Case Report + Investigate.
    contextual_explanation: dict | None = None
    # Operator-filled Persian handoff header for bilingual incident export.
    report_handoff: dict | None = None


class AlertExplanationSaveRequest(BaseModel):
    """Persist Ambient Copilot explain Markdown for later reuse."""

    markdown: str
    model: str | None = None


class AlertInvestigationReportSaveRequest(BaseModel):
    """Persist AI Investigation Markdown for bilingual incident export."""

    markdown: str
    investigation_id: str | None = None


class AlertReportHandoffRequest(BaseModel):
    """Operator-filled Persian handoff header fields for incident export."""

    audience: str | None = None
    prepared_by: str | None = None
    project_name: str | None = None
    analyst: str | None = None
    approved_by: str | None = None


class AlertSnoozeRequest(BaseModel):
    """Snooze an alert from the mobile responder PWA."""

    duration_minutes: int | None = None
    until: datetime | None = None
    reason: str | None = None


class AlertFacet(BaseModel):
    value: str
    label: str
    count: int
    triage_waiting: int = 0
    true_positive: int = 0
    false_positive: int = 0
    benign: int = 0
    escalate: int = 0


class AlertFacets(BaseModel):
    rule_names: list[AlertFacet] = []
    connectors: list[AlertFacet] = []


class AlertListResponse(BaseModel):
    items: list[AlertResponse]
    total: int
    page: int
    page_size: int
    pages: int
    facets: AlertFacets = AlertFacets()

    @computed_field
    @property
    def alerts(self) -> list[AlertResponse]:
        """Alias for consoles that historically read ``alerts`` instead of ``items``."""
        return self.items


class AlertUpdateRequest(BaseModel):
    status: str | None = None
    priority: int | None = None
    tags: list[str] | None = None
    assigned_to_id: uuid.UUID | None = None
    case_id: uuid.UUID | None = None


class AlertStatsResponse(BaseModel):
    total: int
    by_severity: dict[str, int]
    by_status: dict[str, int]
    new_last_24h: int
    critical_open: int


class AlertFacetItem(BaseModel):
    value: str
    label: str
    count: int


class AlertFilterFacetsResponse(BaseModel):
    total: int = 0
    stage: list[AlertFacetItem] = []
    status: list[AlertFacetItem] = []
    severity: list[AlertFacetItem] = []
    disposition: list[AlertFacetItem] = []
    confidence: list[AlertFacetItem] = []
    resolved_by: list[AlertFacetItem] = []
    rules: list[AlertFacetItem] = []
    tactics: list[AlertFacetItem] = []
    techniques: list[AlertFacetItem] = []
    hosts: list[AlertFacetItem] = []
    users: list[AlertFacetItem] = []
    cases: list[AlertFacetItem] = []
    case: dict[str, int] = {}
    duplicates: dict[str, int] = {}
    signal: dict[str, int] = {}


class AlertViewCountsResponse(BaseModel):
    views: dict[str, int] = {}
    cards: dict[str, int] = {}
    summary: dict[str, int] = {}


class AlertReopenRequest(BaseModel):
    reason: str | None = None


class AlertSubmitRequest(BaseModel):
    """Direct-write alert submission payload.

    The founder-flow demo (`aisoc submit <file>`) and any operator who wants
    to land a hand-crafted alert on the local dev stack without a connector
    POST one of these. The body intentionally mirrors the ingest envelope
    used by real connectors so the same fixture works against either path:

        { connector_id, connector_type, source_format, events: [...] }

    The single payload synthesises one ``Alert`` row, written directly into
    the tenant's database, so the result is visible in
    ``GET /api/v1/alerts`` and the web console within the same second.
    This deliberately bypasses the Kafka detection/correlation pipeline
    (which fresh clones don't run by default) so the documented "alert in
    seconds" promise in the quickstart actually holds.
    """

    events: list[dict] = []
    connector_id: str | None = None
    connector_type: str | None = None
    source_format: str | None = None
    title: str | None = None
    description: str | None = None
    severity: str | None = None
    tags: list[str] | None = None


# Map vendor-native severity strings to the canonical AiSOC severity ladder.
# Keep this in sync with the five-tier ladder documented in AGENTS.md
# (info | low | medium | high | critical).
_SEVERITY_MAP = {
    "info": "info",
    "informational": "info",
    "debug": "info",
    "low": "low",
    "minor": "low",
    "warning": "low",
    "medium": "medium",
    "moderate": "medium",
    "warn": "medium",
    "high": "high",
    "error": "high",
    "major": "high",
    "critical": "critical",
    "crit": "critical",
    "severe": "critical",
    "fatal": "critical",
    "emergency": "critical",
}
_SEVERITY_PRIORITY = {
    "info": 10,
    "low": 30,
    "medium": 50,
    "high": 75,
    "critical": 95,
}


def _normalize_severity(raw: str | None) -> str:
    if not raw:
        return "medium"
    return _SEVERITY_MAP.get(raw.strip().lower(), "medium")


def _max_severity(values: list[str]) -> str:
    """Pick the highest severity from a list using the canonical ladder."""
    ladder = ["info", "low", "medium", "high", "critical"]
    best = "info"
    for v in values:
        if ladder.index(v) > ladder.index(best):
            best = v
    return best


def _coerce_published(event: dict, now: datetime | None = None) -> tuple[datetime | None, bool]:
    """Extract a bounded event timestamp from an OCSF / Okta-shaped dict.

    Thin wrapper around :func:`app.services.timestamp_bounds.coerce_with_bounds`
    that gives the rest of this module a stable, locally-named helper. The
    underlying function scans the canonical timestamp fields
    (``published`` / ``time`` / ``@timestamp`` / ``timestamp`` / ``eventTime``),
    parses strings, ``datetime`` objects, and Unix epochs (seconds **or**
    milliseconds), and clamps out-of-window values to the configured
    ``MIN_AGE`` / ``MAX_FUTURE`` window so a broken connector can't poison
    SLA timers with a 1970 or 2099 timestamp.

    Returns ``(datetime | None, was_clamped)`` — ``was_clamped`` is ``True``
    iff the parsed timestamp had to be pinned to a boundary, useful so the
    caller can audit-tag the resulting alert.
    """
    return coerce_with_bounds(event, now=now)


def _synthesise_alert_from_events(
    *,
    tenant_id: uuid.UUID,
    events: list[dict],
    connector_type: str | None,
    override_title: str | None,
    override_description: str | None,
    override_severity: str | None,
    override_tags: list[str] | None,
    idempotency_key: str | None = None,
) -> Alert:
    """Build a single ``Alert`` row that represents the submitted event batch.

    The shape of incoming events is intentionally loose — they may be raw
    OCSF, Okta system-log entries, or any dict with the usual suspects
    (``displayMessage``, ``severity``, ``actor``, ``client``, ``published``).
    The function extracts what it can and falls back to safe defaults.

    Callers should hand us **already sanitised** events
    (:func:`app.services.event_sanitiser.sanitise_event_batch`) so that
    bearer tokens / API keys / passwords embedded in connector payloads
    never reach ``alerts.raw_event``. We do **not** redact in here because
    we still want to surface the raw shape for diagnostics — sanitisation
    is the endpoint's responsibility, this function trusts its input.

    ``idempotency_key`` is plumbed through to the resulting ORM instance
    so the caller can persist it atomically with the row. The synthesise
    function itself does no lookup — that's the endpoint's job.
    """
    first = events[0] if events else {}

    # Title
    title = override_title or first.get("displayMessage") or first.get("eventType") or first.get("name") or "AiSOC submitted alert"

    # Severity: pick the highest in the batch unless overridden
    severities = [_normalize_severity(e.get("severity")) for e in events]
    severity = _normalize_severity(override_severity) if override_severity else (_max_severity(severities) if severities else "medium")
    priority = _SEVERITY_PRIORITY[severity]

    # Description: count + first event hint
    description = override_description or (f"Submitted via aisoc submit / API. {len(events)} event(s) in batch. First event: {title}.")

    # Affected entities
    affected_ips: list[str] = []
    affected_hosts: list[str] = []
    affected_users: list[str] = []
    earliest: datetime | None = None
    latest: datetime | None = None
    # We need a single ``now`` reference so every timestamp in the batch
    # is clamped against the same window — otherwise a batch that takes
    # 50ms to process could clamp the first event's "max future" to one
    # value and the last event's to another, which would be confusing
    # to debug and arguably wrong.
    now = now_utc()
    any_clamped = False

    for event in events:
        actor = event.get("actor") or {}
        client = event.get("client") or {}

        # User: collect candidate identifiers in priority order; skip the
        # actor entirely if *any* of them already appears in
        # ``affected_users`` (i.e. we've already recorded this person under
        # a different identifier in an earlier event).
        actor_identifiers = [
            actor[key] for key in ("alternateId", "displayName", "email", "name", "id") if isinstance(actor.get(key), str) and actor[key]
        ]
        if actor_identifiers and not any(ident in affected_users for ident in actor_identifiers):
            affected_users.append(actor_identifiers[0])

        # IP from client
        ip = client.get("ipAddress") or client.get("ip")
        if isinstance(ip, str) and ip and ip not in affected_ips:
            affected_ips.append(ip)

        # Host from client geographicalContext or client.id
        geo = client.get("geographicalContext") or {}
        host_hint = client.get("device") or client.get("id") or geo.get("city")
        if isinstance(host_hint, str) and host_hint and host_hint not in affected_hosts:
            affected_hosts.append(host_hint)

        # Timestamps — bounded against MIN_AGE / MAX_FUTURE so a broken
        # connector emitting 1970-01-01 or 2099-12-31 doesn't poison the
        # SLA timers or push the alert outside the retention window.
        ts, clamped = _coerce_published(event, now=now)
        if clamped:
            any_clamped = True
        if ts is not None:
            if earliest is None or ts < earliest:
                earliest = ts
            if latest is None or ts > latest:
                latest = ts

    event_time = latest or earliest or now
    first_seen = earliest or now
    last_seen = latest or now

    # Tags: combine override + a marker so demo alerts are recognisable.
    # When *any* event in the batch had its timestamp clamped, drop an
    # ``ts-clamped`` tag so analysts (and the audit log) can spot a
    # source-side timestamp problem without re-running the math.
    tags = list(override_tags or [])
    if "submitted" not in tags:
        tags.append("submitted")
    if connector_type and connector_type not in tags:
        tags.append(connector_type)
    if any_clamped and "ts-clamped" not in tags:
        tags.append("ts-clamped")

    return Alert(
        tenant_id=tenant_id,
        title=title,
        description=description,
        severity=severity,
        status="new",
        priority=priority,
        category="identity" if "okta" in (connector_type or "").lower() else None,
        connector_type=connector_type,
        # JSONB list columns: populate explicitly so the response model
        # validation never trips on ``None`` for fresh inserts (the
        # ``default=list`` column default only fires after a real flush
        # against Postgres, not in unit tests with a mocked session).
        mitre_tactics=[],
        mitre_techniques=[],
        ai_recommendations=[],
        affected_ips=affected_ips,
        affected_hosts=affected_hosts,
        affected_users=affected_users,
        tags=tags,
        raw_event={
            "events": events,
            "connector_type": connector_type,
            "source": "aisoc-submit-api",
            "timestamps_clamped": any_clamped,
        },
        event_time=event_time,
        first_seen=first_seen,
        last_seen=last_seen,
        created_at=now,
        updated_at=now,
        idempotency_key=idempotency_key,
    )


@router.post(
    "/submit",
    response_model=AlertResponse,
    status_code=status.HTTP_201_CREATED,
)
async def submit_alert(
    payload: AlertSubmitRequest,
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:write"))],
    db: TenantDBSession,
    idempotency_key: Annotated[
        str | None,
        Header(
            alias="Idempotency-Key",
            description=(
                "Optional opaque client-supplied key (8–128 chars, "
                "[A-Za-z0-9._:-]). When supplied, a retry of the same key "
                "for the same tenant returns the existing alert with HTTP "
                "200 instead of creating a duplicate."
            ),
        ),
    ] = None,
) -> AlertResponse:
    """Submit one alert directly from an OCSF event batch.

    This is the destination for `aisoc submit <file>` and the local-dev fast
    path documented in the quickstart. We deliberately bypass the Kafka
    detect/correlate/fuse pipeline (which fresh clones don't run by default)
    so that a hand-crafted fixture lands in the database — and therefore in
    ``GET /api/v1/alerts`` and the web console — within the same second.

    **Hardening (Batch 8 / H-5)**:

    * **Payload caps** — events are first run through
      :func:`app.services.event_sanitiser.sanitise_event_batch`, which
      enforces ``AISOC_SUBMIT_MAX_EVENTS`` (default 200), per-event size
      ``AISOC_SUBMIT_MAX_EVENT_BYTES`` (default 64 KiB), and total batch
      size ``AISOC_SUBMIT_MAX_TOTAL_BYTES`` (default 1 MiB). Violations
      return ``413 Payload Too Large`` rather than the 200 OK + truncated
      alert we used to silently emit.
    * **Secret redaction** — the sanitiser also redacts keys matching
      common secret patterns (``password``, ``token``, ``api_key``, …)
      *before* the payload is persisted to ``alerts.raw_event``, so a
      leaky connector cannot smuggle bearer tokens into the alert table
      where they would be visible to every analyst with ``alerts:read``.
    * **Idempotency** — when the client supplies an ``Idempotency-Key``
      header, the resulting alert is keyed ``(tenant_id, idempotency_key)``
      via a partial unique index (migration ``044``). A retry of the
      same key resolves to the existing row and returns HTTP ``200``
      instead of creating a duplicate, so at-least-once connectors and
      the ``aisoc submit`` CLI can retry safely on network blips.
    * **Timestamp bounds** — event timestamps outside the configured
      retention window are clamped (see
      :mod:`app.services.timestamp_bounds`); the resulting alert is
      tagged ``ts-clamped`` so analysts can see the connector misbehaved.

    Authorisation: requires ``alerts:write``. In development mode the
    auth bypass in :mod:`app.api.v1.deps` resolves to the deterministic
    demo tenant, so the documented ``aisoc submit`` CLI works against a
    fresh clone with no token plumbing.
    """
    if not payload.events:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="events must be a non-empty list",
        )

    # Validate Idempotency-Key shape early so a bad header fails fast
    # and never costs us a DB round-trip. We only enforce the regex when
    # the client *supplied* a key — the column itself remains nullable.
    #
    # We also strip CR/LF immediately after the regex passes. The regex
    # already forbids those characters (the charset is [A-Za-z0-9._:-]),
    # so this is a no-op for any well-formed key, but it makes the
    # sanitisation explicit at the source. CodeQL's ``py/log-injection``
    # taint analysis does not understand regex-based validation, so
    # without this explicit ``.replace`` it keeps flagging every
    # downstream ``logger.*(extra={"idempotency_key": idempotency_key})``
    # call as a log-injection sink.
    if idempotency_key is not None:
        idempotency_key = idempotency_key.strip().replace("\r", "").replace("\n", " ")
        if not _IDEMPOTENCY_KEY_RE.match(idempotency_key):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=("Idempotency-Key must be 8–128 ASCII chars matching [A-Za-z0-9._:-]"),
            )

        # Cheap check first — if a row with this (tenant, key) already
        # exists, return it without doing any sanitisation/synthesis
        # work. This is the hot path for connector retries.
        existing = await db.execute(
            select(Alert).where(
                and_(
                    Alert.tenant_id == current_user.tenant_id,
                    Alert.idempotency_key == idempotency_key,
                )
            )
        )
        cached = existing.scalar_one_or_none()
        if cached is not None:
            logger.info(
                "alert.submitted.idempotent_hit",
                extra={
                    "alert_id": str(cached.id),
                    "tenant_id": str(cached.tenant_id),
                    "idempotency_key": _log_safe(idempotency_key),
                },
            )
            return AlertResponse.model_validate(cached)

    # Sanitise the batch: redact secrets and enforce size caps. Only the
    # *batch-length* cap raises ``SubmitPayloadTooLarge`` (translated to
    # HTTP 413) — per-event and total-bytes overruns are handled inline
    # by the sanitiser by replacing oversized payloads with a small
    # truncation marker, so one rogue event doesn't drop the rest of the
    # batch. The ``stats`` dict gives us a one-line audit summary of what
    # was redacted/truncated.
    try:
        sanitised_events, sanitise_stats = sanitise_event_batch(payload.events)
    except SubmitPayloadTooLarge as exc:
        logger.warning(
            "alert.submit.payload_too_large",
            extra={
                "tenant_id": str(current_user.tenant_id),
                "reason": str(exc),
                "raw_event_count": len(payload.events),
            },
        )
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=str(exc),
        ) from exc

    alert = _synthesise_alert_from_events(
        tenant_id=current_user.tenant_id,
        events=sanitised_events,
        connector_type=payload.connector_type,
        override_title=payload.title,
        override_description=payload.description,
        override_severity=payload.severity,
        override_tags=payload.tags,
        idempotency_key=idempotency_key,
    )

    db.add(alert)
    try:
        await db.flush()
    except IntegrityError as exc:
        # Race condition: another concurrent request landed the same
        # (tenant_id, idempotency_key) between our SELECT above and our
        # INSERT. The partial unique index from migration 044 catches
        # this — rather than 500ing, roll back and return whichever row
        # actually won the race, preserving the idempotency contract.
        await db.rollback()
        if idempotency_key is None:
            # Not an idempotency race — re-raise as a generic 500 so
            # the operator sees the real issue (e.g. NOT NULL violation
            # on a column we forgot to populate).
            logger.exception("alert.submit.integrity_error")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="failed to persist alert",
            ) from exc

        existing = await db.execute(
            select(Alert).where(
                and_(
                    Alert.tenant_id == current_user.tenant_id,
                    Alert.idempotency_key == idempotency_key,
                )
            )
        )
        cached = existing.scalar_one_or_none()
        if cached is None:
            # The unique index complained but no row is visible — this
            # really is a 500. Don't pretend it succeeded.
            logger.exception(
                "alert.submit.idempotency_race_no_row",
                extra={
                    "tenant_id": str(current_user.tenant_id),
                    "idempotency_key": _log_safe(idempotency_key),
                },
            )
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="failed to persist alert",
            ) from exc

        logger.info(
            "alert.submitted.idempotent_race_resolved",
            extra={
                "alert_id": str(cached.id),
                "tenant_id": str(cached.tenant_id),
                "idempotency_key": _log_safe(idempotency_key),
            },
        )
        return AlertResponse.model_validate(cached)

    await db.refresh(alert)

    logger.info(
        "alert.submitted",
        extra={
            "alert_id": str(alert.id),
            "tenant_id": str(alert.tenant_id),
            "severity": alert.severity,
            "events": len(sanitised_events),
            "connector_type": _log_safe(payload.connector_type),
            "idempotency_key": _log_safe(idempotency_key),
            "timestamps_clamped": "ts-clamped" in (alert.tags or []),
            "redacted_keys": sanitise_stats.get("redacted", 0),
            "truncated_events": sanitise_stats.get("truncated", 0),
        },
    )

    # Creation-time automation rules are NOT fired here. The alert row is left
    # with ``automation_rules_evaluated_at`` NULL, which queues it for
    # ``app.workers.rule_evaluator``: that worker is the single owner of
    # ``alert.created`` evaluation, so an alert from fusion's AlertSink (which
    # never reaches this endpoint) is treated exactly like one submitted here.

    return await _single_alert_response(db, alert)


@router.get("", response_model=AlertListResponse)
async def list_alerts(
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    db: TenantDBSession,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=500),
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    category: str | None = Query(default=None),
    assigned_to_me: bool = Query(default=False),
    search: str | None = Query(default=None),
    min_confidence: int | None = Query(default=None, ge=0, le=100),
    confidence_label: str | None = Query(default=None),
    funnel_stage: str | None = Query(default=None),
    disposition: str | None = Query(default=None),
    case_state: Literal["uncased"] | None = None,
    rule_names: list[str] | None = Query(default=None),
    connector_ids: list[uuid.UUID] | None = Query(default=None),
    include_facets: bool = False,
    # Work-queue filters for the redesigned Alerts page (derived, no schema change).
    stage: Annotated[list[str] | None, Query()] = None,
    statuses: Annotated[list[str] | None, Query()] = None,
    severities: Annotated[list[str] | None, Query()] = None,
    case: str | None = None,
    duplicates: str | None = None,
    group: str | None = None,
    dispositions: Annotated[list[str] | None, Query()] = None,
    confidence: Annotated[list[str] | None, Query()] = None,
    resolved_by: Annotated[list[str] | None, Query()] = None,
    rule: Annotated[list[str] | None, Query()] = None,
    mitre_technique: Annotated[list[str] | None, Query()] = None,
    mitre_tactic: Annotated[list[str] | None, Query()] = None,
    host: str | None = None,
    user: str | None = None,
    tag: Annotated[list[str] | None, Query()] = None,
    assigned_to: str | None = None,
    signal: str | None = None,
    sort: str | None = None,
) -> AlertListResponse:
    """List alerts for the current tenant with filtering and pagination.

    `case_state=uncased` restricts the result to canonical alerts that are not
    owned by a case. Manual case creation uses this bounded, server-side view so
    the picker never receives deduplicated or already-owned evidence.

    `min_confidence` / `confidence_label` let the queue workbench (PR-5) and
    /alerts page filter on the fusion-emitted confidence signal (W3). Alerts
    that pre-date the confidence column will have NULL and therefore won't
    match either filter — that's intentional; analysts who care about
    confidence should only see alerts that actually carry the signal.

    `funnel_stage` / `disposition` power the SOC Funnel board filters.

    Soft-deduped losers (``funnel_stage=deduplicated``) are hidden from the
    default Alerts workbench — they belong on the SOC Funnel Deduplicated
    column. Pass ``funnel_stage=deduplicated`` explicitly to inspect them.
    """
    from app.services.alert_views import (
        AlertQuery,
        build_alert_filters,
        order_clauses,
        prepare_query,
    )
    from app.services.funnel_stages import FUNNEL_STAGES, normalize_stage

    # Direct Python callers (unit tests) can omit legacy ``Query(default=...)``
    # parameters; those arrive as ``Query`` sentinels instead of ``None``.
    rule_names = rule_names if isinstance(rule_names, list) else None
    connector_ids = connector_ids if isinstance(connector_ids, list) else None
    severity = severity if isinstance(severity, str) else None
    status = status if isinstance(status, str) else None
    category = category if isinstance(category, str) else None
    assigned_to_me = assigned_to_me if isinstance(assigned_to_me, bool) else False
    search = search if isinstance(search, str) else None
    min_confidence = min_confidence if isinstance(min_confidence, int) else None
    confidence_label = confidence_label if isinstance(confidence_label, str) else None
    funnel_stage = funnel_stage if isinstance(funnel_stage, str) else None
    disposition = disposition if isinstance(disposition, str) else None
    case_state = case_state if isinstance(case_state, str) else None
    include_facets = include_facets if isinstance(include_facets, bool) else False

    if funnel_stage is not None:
        stage_norm = normalize_stage(funnel_stage, default="")
        if stage_norm not in FUNNEL_STAGES:
            raise HTTPException(
                status_code=400,
                detail=f"funnel_stage must be one of: {', '.join(FUNNEL_STAGES)}",
            )
        funnel_stage = stage_norm
    normalized_stages: list[str] | None = None
    if stage:
        normalized_stages = []
        for raw_stage in stage:
            normalized = normalize_stage(raw_stage, default="")
            if normalized not in FUNNEL_STAGES:
                raise HTTPException(
                    status_code=400,
                    detail=f"stage must be one of: {', '.join(FUNNEL_STAGES)}",
                )
            normalized_stages.append(normalized)
    if confidence_label is not None and confidence_label not in {"high", "medium", "low"}:
        raise HTTPException(
            status_code=400,
            detail="confidence_label must be one of: high, medium, low",
        )
    if duplicates is not None and duplicates not in {"hide", "only", "has"}:
        raise HTTPException(status_code=400, detail="duplicates must be one of: hide, only, has")
    if signal is not None and signal not in {"only", "exclude"}:
        raise HTTPException(status_code=400, detail="signal must be one of: only, exclude")
    if sort is not None and sort not in {"priority", "time", "severity"}:
        raise HTTPException(status_code=400, detail="sort must be one of: priority, time, severity")

    query = AlertQuery(
        tenant_id=current_user.tenant_id,
        user_id=current_user.user_id,
        severity=severity,
        status=status,
        category=category,
        assigned_to_me=assigned_to_me,
        search=search,
        min_confidence=min_confidence,
        confidence_label=confidence_label,
        funnel_stage=funnel_stage,
        disposition=disposition,
        case_state=case_state,
        rule_names=rule_names,
        connector_ids=connector_ids,
        stages=normalized_stages,
        statuses=statuses,
        severities=severities,
        dispositions=dispositions,
        confidence=confidence,
        resolved_by=resolved_by,
        rule=rule,
        mitre_technique=mitre_technique,
        mitre_tactic=mitre_tactic,
        host=host,
        user=user,
        tag=tag,
        assigned_to=assigned_to,
        signal=signal,
        case=case,
        duplicates=duplicates,
        group=group,
        sort=sort,
    )
    try:
        filters = build_alert_filters(query)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if query.mitre_tactic:
        query = await prepare_query(db, query)
        try:
            filters = build_alert_filters(query)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    rule_facet_filters = build_alert_filters(query, skip=frozenset({"rules"}))
    connector_facet_filters = build_alert_filters(query, skip=frozenset({"connector_ids"}))

    # Count
    count_result = await db.execute(select(func.count()).select_from(Alert).where(and_(*filters)))
    total = count_result.scalar_one()

    # Fetch
    offset = (page - 1) * page_size
    result = await db.execute(
        select(Alert)
        .where(and_(*filters))
        .order_by(*order_clauses(query))
        .offset(offset)
        .limit(page_size)
    )
    alerts = list(result.scalars().all())
    items = await _alert_responses(db, alerts, include_dup_summaries=True)

    facets = AlertFacets()
    if include_facets is True:
        rule_rows = (
            await db.execute(
                select(Alert.rule_name, func.count(Alert.id))
                .where(
                    and_(
                        *rule_facet_filters,
                        Alert.rule_name.is_not(None),
                        Alert.rule_name != "",
                    )
                )
                .group_by(Alert.rule_name)
                .order_by(func.count(Alert.id).desc(), Alert.rule_name.asc())
            )
        ).all()
        connector_rows = (
            await db.execute(
                select(Connector.id, Connector.name, func.count(Alert.id))
                .join(Alert, Alert.connector_id == Connector.id)
                .where(
                    and_(
                        *connector_facet_filters,
                        Connector.tenant_id == current_user.tenant_id,
                    )
                )
                .group_by(Connector.id, Connector.name)
                .order_by(func.count(Alert.id).desc(), Connector.name.asc())
            )
        ).all()
        triage_rule_rows = (
            await db.execute(
                select(Alert.rule_name, Alert.disposition, func.count(Alert.id))
                .where(
                    and_(
                        *rule_facet_filters,
                        Alert.rule_name.is_not(None),
                        Alert.rule_name != "",
                    )
                )
                .group_by(Alert.rule_name, Alert.disposition)
            )
        ).all()
        triage_counts: dict[str, dict[str, int]] = {}
        for rule_name, disposition, count in triage_rule_rows:
            key = str(rule_name)
            bucket = triage_counts.setdefault(key, {})
            normalized = str(disposition or "waiting").strip().lower()
            if not normalized:
                normalized = "waiting"
            if normalized in {
                "needs_review",
                "needs-review",
                "likely_tp",
                "likely-tp",
                "needs_triage",
                "triage_waiting",
            }:
                normalized = "waiting"
            bucket[normalized] = int(count)

        facets = AlertFacets(
            rule_names=[
                AlertFacet(
                    value=str(value),
                    label=str(value),
                    count=int(count),
                    triage_waiting=int(triage_counts.get(str(value), {}).get("waiting", 0)),
                    true_positive=int(triage_counts.get(str(value), {}).get("true_positive", 0)),
                    false_positive=int(triage_counts.get(str(value), {}).get("false_positive", 0)),
                    benign=int(triage_counts.get(str(value), {}).get("benign", 0)),
                    escalate=int(triage_counts.get(str(value), {}).get("escalate", 0)),
                )
                for value, count in rule_rows
            ],
            connectors=[
                AlertFacet(value=str(value), label=str(label), count=int(count))
                for value, label, count in connector_rows
            ],
        )

    return AlertListResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        pages=(total + page_size - 1) // page_size,
        facets=facets,
    )


@router.get("/facets", response_model=AlertFilterFacetsResponse)
async def get_alert_facets(
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    db: TenantDBSession,
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    category: str | None = Query(default=None),
    assigned_to_me: bool = Query(default=False),
    search: str | None = Query(default=None),
    min_confidence: int | None = Query(default=None, ge=0, le=100),
    confidence_label: str | None = Query(default=None),
    funnel_stage: str | None = Query(default=None),
    disposition: str | None = Query(default=None),
    case_state: Literal["uncased"] | None = None,
    rule_names: list[str] | None = Query(default=None),
    connector_ids: list[uuid.UUID] | None = Query(default=None),
    stage: Annotated[list[str] | None, Query()] = None,
    statuses: Annotated[list[str] | None, Query()] = None,
    severities: Annotated[list[str] | None, Query()] = None,
    case: str | None = None,
    duplicates: str | None = None,
    group: str | None = None,
    dispositions: Annotated[list[str] | None, Query()] = None,
    confidence: Annotated[list[str] | None, Query()] = None,
    resolved_by: Annotated[list[str] | None, Query()] = None,
    rule: Annotated[list[str] | None, Query()] = None,
    mitre_technique: Annotated[list[str] | None, Query()] = None,
    mitre_tactic: Annotated[list[str] | None, Query()] = None,
    host: str | None = None,
    user: str | None = None,
    tag: Annotated[list[str] | None, Query()] = None,
    assigned_to: str | None = None,
    signal: str | None = None,
    sort: str | None = None,
) -> AlertFilterFacetsResponse:
    """Facet counts for the Alerts work-queue filters.

    Counts respect all other active filters (standard faceting: each
    dimension ignores its own filter). Tenant-scoped and derived from the
    same filter engine as ``GET /alerts`` (no extra schema).
    """
    from app.services.alert_views import AlertQuery, build_alert_facets
    from app.services.funnel_stages import FUNNEL_STAGES, normalize_stage

    if funnel_stage is not None:
        stage_norm = normalize_stage(funnel_stage, default="")
        if stage_norm not in FUNNEL_STAGES:
            raise HTTPException(
                status_code=400,
                detail=f"funnel_stage must be one of: {', '.join(FUNNEL_STAGES)}",
            )
        funnel_stage = stage_norm
    normalized_stages: list[str] | None = None
    if stage:
        normalized_stages = []
        for raw_stage in stage:
            normalized = normalize_stage(raw_stage, default="")
            if normalized not in FUNNEL_STAGES:
                raise HTTPException(status_code=400, detail="invalid stage")
            normalized_stages.append(normalized)
    if confidence_label is not None and confidence_label not in {"high", "medium", "low"}:
        raise HTTPException(status_code=400, detail="confidence_label must be one of: high, medium, low")

    query = AlertQuery(
        tenant_id=current_user.tenant_id,
        user_id=current_user.user_id,
        severity=severity,
        status=status,
        category=category,
        assigned_to_me=assigned_to_me,
        search=search,
        min_confidence=min_confidence,
        confidence_label=confidence_label,
        funnel_stage=funnel_stage,
        disposition=disposition,
        case_state=case_state,
        rule_names=rule_names,
        connector_ids=connector_ids,
        stages=normalized_stages,
        statuses=statuses,
        severities=severities,
        dispositions=dispositions,
        confidence=confidence,
        resolved_by=resolved_by,
        rule=rule,
        mitre_technique=mitre_technique,
        mitre_tactic=mitre_tactic,
        host=host,
        user=user,
        tag=tag,
        assigned_to=assigned_to,
        signal=signal,
        case=case,
        duplicates=duplicates,
        group=group,
        sort=sort,
    )
    try:
        payload = await build_alert_facets(db, query)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return AlertFilterFacetsResponse.model_validate(payload)


@router.get("/views/counts", response_model=AlertViewCountsResponse)
async def get_alert_view_counts(
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    db: TenantDBSession,
) -> AlertViewCountsResponse:
    """Live counts for system views, header cards and the summary strip.

    Every count runs through the same filter engine as ``GET /alerts`` so the
    view badge always equals the list total for that view.
    """
    from app.services.alert_views import build_view_counts

    payload = await build_view_counts(db, current_user.tenant_id, current_user.user_id)
    return AlertViewCountsResponse.model_validate(payload)


@router.get("/stats", response_model=AlertStatsResponse)
async def get_alert_stats(
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    db: DBSession,
) -> AlertStatsResponse:
    """Get alert statistics for the dashboard."""
    from datetime import timedelta

    from app.services.funnel_stages import DEDUPLICATED

    # Soft-deduped copies live in the Funnel Deduplicated column only.
    tenant_filter = and_(
        Alert.tenant_id == current_user.tenant_id,
        Alert.funnel_stage.is_distinct_from(DEDUPLICATED),
    )

    # Total count
    total_result = await db.execute(select(func.count()).select_from(Alert).where(tenant_filter))
    total = total_result.scalar_one()

    # By severity
    sev_result = await db.execute(select(Alert.severity, func.count()).where(tenant_filter).group_by(Alert.severity))
    by_severity = {row[0]: row[1] for row in sev_result.all()}

    # By status
    status_result = await db.execute(select(Alert.status, func.count()).where(tenant_filter).group_by(Alert.status))
    by_status = {row[0]: row[1] for row in status_result.all()}

    # New last 24h
    cutoff = datetime.now(UTC) - timedelta(hours=24)
    new_24h_result = await db.execute(select(func.count()).select_from(Alert).where(and_(tenant_filter, Alert.created_at >= cutoff)))
    new_last_24h = new_24h_result.scalar_one()

    # Critical open
    crit_result = await db.execute(
        select(func.count())
        .select_from(Alert)
        .where(and_(tenant_filter, Alert.severity == "critical", Alert.status.in_(["new", "triaging", "in_progress"])))
    )
    critical_open = crit_result.scalar_one()

    return AlertStatsResponse(
        total=total,
        by_severity=by_severity,
        by_status=by_status,
        new_last_24h=new_last_24h,
        critical_open=critical_open,
    )


# NOTE: `/queue` is defined here — *before* `/{alert_id}` — on purpose.
# FastAPI matches routes top-down, so a static path must precede the
# parametric path of the same depth or the framework will route
# `GET /alerts/queue` into `get_alert(alert_id="queue")` and 422.
@router.get("/queue", response_model=QueueResponse)
async def get_alert_queue(
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    db: TenantDBSession,
    owner: Literal["me", "unassigned", "all"] = Query(default="all"),
    period: Literal["24h", "7d", "30d", "all"] = Query(default="all"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
) -> QueueResponse:
    """Investigation Queue workbench feed.

    Returns the prioritised list of alerts the analyst should work on
    next: alerts assigned to them, followed by unassigned
    critical/high alerts, ordered by SLA due time.

    The endpoint also returns ``counts`` for both buckets unconditionally
    so the topbar badge and the workbench tabs can render without an
    extra round-trip.
    """
    return await build_queue(
        db,
        tenant_id=current_user.tenant_id,
        user_id=current_user.user_id,
        owner=owner,
        period=period,
        page=page,
        page_size=page_size,
    )


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


async def _resolve_alert_alias(
    db: DBSession,
    tenant_id: uuid.UUID,
    alert_id: uuid.UUID | None,
    title: str | None,
    host: str | None,
):
    """Map a fusion-minted RBA id onto the live Postgres row.

    Splunk re-polls often stored the notable under a legacy uuid4 while
    Entities kept a later uuid5 that ``WHERE NOT EXISTS (dedup_hash)``
    never inserted. Resolve by source-event id, then title (+ host).
    Always scoped to the caller's tenant.
    """
    if alert_id is not None:
        by_source = await db.execute(
            select(Alert)
            .where(
                Alert.tenant_id == tenant_id,
                Alert.source_event_ids.contains([str(alert_id)]),
            )
            .order_by(Alert.event_time.desc())
            .limit(1)
        )
        found = by_source.scalar_one_or_none()
        if found is not None:
            return found
    title_norm = (title or "").strip()
    host_norm = (host or "").strip()
    if not title_norm and not host_norm:
        return None
    filters = [Alert.tenant_id == tenant_id]
    if title_norm:
        filters.append(func.lower(Alert.title) == title_norm.lower())
    if host_norm:
        escaped = _escape_like(host_norm)
        host_clause = or_(
            Alert.affected_hosts.contains([host_norm]),
            cast(Alert.raw_event, String).ilike(f"%{escaped}%", escape="\\"),
        )
        title_filters = list(filters) + [host_clause]
        result = await db.execute(
            select(Alert).where(and_(*title_filters)).order_by(Alert.event_time.desc()).limit(1)
        )
        found = result.scalar_one_or_none()
        if found is not None:
            return found
    if title_norm:
        result = await db.execute(
            select(Alert)
            .where(Alert.tenant_id == tenant_id, func.lower(Alert.title) == title_norm.lower())
            .order_by(Alert.event_time.desc())
            .limit(1)
        )
        found = result.scalar_one_or_none()
        if found is not None:
            return found
        escaped = _escape_like(title_norm)
        result = await db.execute(
            select(Alert)
            .where(
                Alert.tenant_id == tenant_id,
                Alert.title.ilike(f"%{escaped}%", escape="\\"),
            )
            .order_by(Alert.event_time.desc())
            .limit(1)
        )
        found = result.scalar_one_or_none()
        if found is not None:
            return found
    if host_norm:
        escaped = _escape_like(host_norm)
        result = await db.execute(
            select(Alert)
            .where(
                Alert.tenant_id == tenant_id,
                or_(
                    Alert.affected_hosts.contains([host_norm]),
                    cast(Alert.raw_event, String).ilike(f"%{escaped}%", escape="\\"),
                ),
            )
            .order_by(Alert.event_time.desc())
            .limit(1)
        )
        return result.scalar_one_or_none()
    return None


_NOTABLE_NS = uuid.UUID("a15c0c00-0000-5568-a150-c000000a1e77")


async def _materialize_notable(
    db: DBSession,
    tenant_id: uuid.UUID,
    title: str,
    host: str | None,
    alert_id: uuid.UUID | None = None,
) -> Alert | None:
    """Write the Splunk notable into the alert store when fusion never persisted it.

    Entity-risk can show a live notable while Postgres is empty (unknown-tenant
    insert, Kafka already consumed). Opening it from Entities must still land
    on the real rule + host, not a demo incident.
    """
    now = datetime.now(UTC)
    row_id = alert_id or uuid.uuid5(_NOTABLE_NS, f"{tenant_id}:{title}:{host or ''}")
    hosts = [host] if host else []
    alert = Alert(
        id=row_id,
        tenant_id=tenant_id,
        title=title[:500],
        description=f"Splunk notable on {host}" if host else "Splunk notable",
        severity="medium",
        status="new",
        priority=50,
        category="siem",
        mitre_tactics=[],
        mitre_techniques=[],
        connector_type="splunk",
        source_event_ids=[],
        ai_recommendations=[],
        affected_ips=[],
        affected_hosts=hosts,
        affected_users=[],
        affected_assets=[],
        child_alert_ids=[],
        is_merged=False,
        raw_event={
            "source": "splunk",
            "search_name": title,
            "host": host,
        },
        enrichment_data={},
        tags=["splunk", "notable"],
        rule_name=title,
        event_time=now,
        first_seen=now,
        last_seen=now,
    )
    try:
        db.add(alert)
        await db.commit()
        await db.refresh(alert)
        return alert
    except IntegrityError:
        await db.rollback()
        existing = await db.execute(
            select(Alert).where(Alert.id == row_id, Alert.tenant_id == tenant_id)
        )
        found = existing.scalar_one_or_none()
        if found is not None:
            return found
        existing = await db.execute(
            select(Alert)
            .where(Alert.tenant_id == tenant_id, func.lower(Alert.title) == title.lower())
            .order_by(Alert.event_time.desc())
            .limit(1)
        )
        return existing.scalar_one_or_none()


async def _build_alert_detail(db: DBSession, alert: Alert) -> AlertDetailResponse:
    if not alert.narrative:
        try:
            inputs = project_alert_to_narrative_inputs(alert)
            narrative_text = build_narrative(inputs)
            if narrative_text:
                alert.narrative = narrative_text
                await db.execute(
                    update(Alert)
                    .where(Alert.id == alert.id)
                    .values(narrative=narrative_text, updated_at=datetime.now(UTC))
                )
                await db.commit()
        except Exception:  # noqa: BLE001 — never let narrative kill a detail view
            logger.warning(
                "narrative lazy-fill failed for alert %s; serving without narrative",
                alert.id,
                exc_info=True,
            )

    # Promote the connector's provenance block (query mode, notable volume,
    # payload source) into the Runbook ledger on first read — the same lazy
    # pattern as the narrative fill above. ``materialize_alert_provenance``
    # checks the ledger first (indexed lookup) so a re-read costs one SELECT
    # and writes nothing. Best effort: a missing table, an unreadable
    # envelope or a disabled feature must never break the view.
    try:
        await materialize_alert_provenance(
            db,
            tenant_id=alert.tenant_id,
            alert_id=alert.id,
            raw_event=alert.raw_event,
        )
    except Exception:  # noqa: BLE001 — bookkeeping must not fail a read
        await db.rollback()
        logger.warning(
            "runbook provenance materialisation failed for alert %s",
            alert.id,
            exc_info=True,
        )
    envelope = await build_rail_envelope(db, alert)
    extra = alert.enrichment_data if isinstance(alert.enrichment_data, dict) else {}
    techniques = [str(t) for t in (alert.mitre_techniques or []) if t]
    mitre_attack = extra.get("mitre_attack") if isinstance(extra.get("mitre_attack"), list) else None
    base = await _single_alert_response(db, alert)
    payload = AlertDetailResponse.model_validate(base.model_dump())
    stored_explanation = (
        extra.get("contextual_explanation")
        if isinstance(extra.get("contextual_explanation"), dict)
        else None
    )
    stored_handoff = (
        extra.get("report_handoff")
        if isinstance(extra.get("report_handoff"), dict)
        else None
    )
    return payload.model_copy(
        update={
            "narrative": alert.narrative,
            "related_entities": envelope.related_entities,
            "mini_timeline": envelope.mini_timeline,
            "recommended_actions": envelope.recommended_actions,
            "raw_event": alert.raw_event or {},
            "llm_payload": alert.llm_payload or None,
            "iocs": extra.get("iocs") if isinstance(extra.get("iocs"), list) else iocs_from_raw(alert.raw_event or {}),
            "mitre_attack": mitre_attack or mitre_attack_rows(techniques),
            "source_ref": extra.get("splunk_source_ref")
            or getattr(alert, "rule_id", None)
            or ((alert.source_event_ids or [None])[0] if getattr(alert, "source_event_ids", None) else None),
            "risk_score": alert.priority,
            "contextual_explanation": stored_explanation,
            "report_handoff": stored_handoff,
        }
    )


@router.get("/lookup", response_model=AlertDetailResponse)
async def lookup_alert(
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    db: DBSession,
    title: str | None = Query(default=None, max_length=500),
    host: str | None = Query(default=None, max_length=256),
) -> AlertDetailResponse:
    """Resolve a live Splunk notable by title/host when RBA has a stale fusion id."""
    alert = await _resolve_alert_alias(
        db,
        current_user.tenant_id,
        None,
        title.strip() if title else None,
        host.strip() if host else None,
    )
    if alert is None and title and title.strip():
        alert = await _materialize_notable(
            db,
            current_user.tenant_id,
            title.strip(),
            host.strip() if host else None,
        )
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    alert = await hydrate_alert_for_detail(db, alert)
    return await _build_alert_detail(db, alert)


@router.get("/{alert_id}", response_model=AlertDetailResponse)
async def get_alert(
    alert_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    db: DBSession,
    title: str | None = Query(default=None, max_length=500),
    host: str | None = Query(default=None, max_length=256),
) -> AlertDetailResponse:
    """Get a single alert by ID, enriched with Investigation Rail data.

    The endpoint returns the standard alert fields plus everything the
    rail needs to render in one shot:

    * a deterministic ``narrative`` (lazily filled and persisted if the
      row was created before fusion started emitting it),
    * ``related_entities`` grouped for pivot,
    * a compact ``mini_timeline``,
    * normalised ``recommended_actions``.

    The lazy-fill is best-effort: if the narrative builder ever raises
    we log and return the alert with ``narrative=None`` so the page
    keeps rendering. The frontend already handles the null case.
    """
    result = await db.execute(select(Alert).where(Alert.id == alert_id, Alert.tenant_id == current_user.tenant_id))
    alert = result.scalar_one_or_none()
    if alert is None:
        alert = await _resolve_alert_alias(
            db,
            current_user.tenant_id,
            alert_id,
            title.strip() if title else None,
            host.strip() if host else None,
        )
    if alert is None and title and title.strip():
        alert = await _materialize_notable(
            db,
            current_user.tenant_id,
            title.strip(),
            host.strip() if host else None,
            alert_id=alert_id,
        )
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    # Never block the Investigation Rail on a slow/hung Splunk lookup.
    alert = await hydrate_alert_for_detail(db, alert)
    return await _build_alert_detail(db, alert)


@router.post("/{alert_id}/investigation-report", response_model=AlertResponse)
async def save_alert_investigation_report(
    alert_id: uuid.UUID,
    body: AlertInvestigationReportSaveRequest,
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:write"))],
    db: DBSession,
) -> AlertResponse:
    """Store AI Investigation Markdown on the alert for Report export."""
    markdown = (body.markdown or "").strip()
    if len(markdown) < 40:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="markdown too short")
    if len(markdown) > 60_000:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="markdown too long")

    result = await db.execute(
        select(Alert).where(Alert.id == alert_id, Alert.tenant_id == current_user.tenant_id)
    )
    alert = result.scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    extra = dict(alert.enrichment_data) if isinstance(alert.enrichment_data, dict) else {}
    extra["investigation_report"] = {
        "markdown": markdown,
        "investigation_id": (body.investigation_id or "").strip() or None,
        "saved_at": datetime.now(UTC).isoformat(),
    }
    await db.execute(
        update(Alert)
        .where(Alert.id == alert_id, Alert.tenant_id == current_user.tenant_id)
        .values(enrichment_data=extra, updated_at=datetime.now(UTC))
    )
    await db.commit()
    await db.refresh(alert)
    return await _single_alert_response(db, alert)


async def _build_alert_incident_markdown(
    db: DBSession,
    alert: Alert,
    *,
    tenant_id: uuid.UUID,
    investigation_markdown: str | None = None,
    handoff_meta: dict[str, str] | None = None,
) -> str:
    """Assemble bilingual report from explain + investigation + llm_payload + runbook."""
    from app.services.bilingual_incident_report import (
        build_alert_report_inputs,
        render_bilingual_incident_report,
    )

    inv_md = (investigation_markdown or "").strip() or None
    extra = alert.enrichment_data if isinstance(alert.enrichment_data, dict) else {}
    if inv_md is None:
        stored_inv = extra.get("investigation_report")
        if isinstance(stored_inv, str) and stored_inv.strip():
            inv_md = stored_inv.strip()
        elif isinstance(stored_inv, dict) and isinstance(stored_inv.get("markdown"), str):
            inv_md = stored_inv["markdown"].strip() or None

    runbook_steps: list[dict] = []
    runbook_procedure: list[dict] = []
    try:
        from app.services.runbook.read import load_runbook

        envelope = await load_runbook(
            db,
            tenant_id=tenant_id,
            subject_type="alert",
            subject_id=alert.id,
        )
        runbook_steps = [step.model_dump(mode="json") for step in envelope.steps]
        runbook_procedure = [stage.model_dump(mode="json") for stage in envelope.procedure]
    except Exception:  # noqa: BLE001 — report must still render without runbook
        logger.warning(
            "alert.report_runbook_load_failed alert_id=%s",
            str(alert.id).replace("\r", "").replace("\n", " ")[:64],
            exc_info=True,
        )

    return render_bilingual_incident_report(
        build_alert_report_inputs(
            alert,
            investigation_markdown=inv_md,
            runbook_steps=runbook_steps,
            runbook_procedure=runbook_procedure,
            handoff_meta=handoff_meta,
        )
    )


@router.post(
    "/{alert_id}/report/handoff",
    response_model=AlertResponse,
    summary="Save operator handoff header fields for the bilingual report",
)
async def save_alert_report_handoff(
    alert_id: uuid.UUID,
    body: AlertReportHandoffRequest,
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:write"))],
    db: DBSession,
) -> AlertResponse:
    """Persist audience/project/analyst fields filled by the operator."""
    from app.services.bilingual_incident_report import normalize_handoff_meta

    result = await db.execute(
        select(Alert).where(Alert.id == alert_id, Alert.tenant_id == current_user.tenant_id)
    )
    alert = result.scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    meta = normalize_handoff_meta(body.model_dump())
    extra = dict(alert.enrichment_data) if isinstance(alert.enrichment_data, dict) else {}
    extra["report_handoff"] = meta
    await db.execute(
        update(Alert)
        .where(Alert.id == alert_id, Alert.tenant_id == current_user.tenant_id)
        .values(enrichment_data=extra, updated_at=datetime.now(UTC))
    )
    await db.commit()
    await db.refresh(alert)
    return await _single_alert_response(db, alert)


@router.get(
    "/{alert_id}/report.md",
    summary="Bilingual incident report (Markdown) for true-positive alerts",
    response_class=PlainTextResponse,
)
async def get_alert_incident_report(
    alert_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    db: DBSession,
    investigation_markdown: str | None = Query(
        default=None,
        description="Optional AI Investigation Markdown to embed in the report body.",
        max_length=40_000,
    ),
) -> PlainTextResponse:
    """Export a bilingual (EN + FA) incident report.

    Gated on analyst disposition ``true_positive`` / ``escalate`` so provisional
    or FP alerts do not produce customer-facing incident reports.

    Body is assembled from Ambient Copilot explain, AI Investigation, curated
    ``llm_payload``, and Runbook procedure/steps — not a thin alert snapshot.
    """
    from app.services.bilingual_incident_report import is_true_positive_disposition

    result = await db.execute(
        select(Alert).where(Alert.id == alert_id, Alert.tenant_id == current_user.tenant_id)
    )
    alert = result.scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    if not is_true_positive_disposition(alert.disposition):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Incident report is available only after disposition true_positive",
        )

    markdown = await _build_alert_incident_markdown(
        db,
        alert,
        tenant_id=current_user.tenant_id,
        investigation_markdown=investigation_markdown,
    )
    # Cache last generated report for Case reuse / audit.
    extra = dict(alert.enrichment_data) if isinstance(alert.enrichment_data, dict) else {}
    extra["incident_report"] = {
        "markdown": markdown[:60_000],
        "generated_at": datetime.now(UTC).isoformat(),
        "languages": ["en", "fa"],
        "sources": ["explain", "investigation", "llm_payload", "runbook"],
    }
    await db.execute(
        update(Alert)
        .where(Alert.id == alert_id, Alert.tenant_id == current_user.tenant_id)
        .values(enrichment_data=extra, updated_at=datetime.now(UTC))
    )
    await db.commit()

    filename = f"alert-{str(alert_id)[:8]}-incident-report.md"
    return PlainTextResponse(
        content=markdown,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/{alert_id}/explanation", response_model=AlertResponse)
async def save_alert_explanation(
    alert_id: uuid.UUID,
    body: AlertExplanationSaveRequest,
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:write"))],
    db: DBSession,
) -> AlertResponse:
    """Persist Ambient Copilot explain output for Case Report + Investigate."""
    from app.services.alert_contextual_explanation import (
        build_explanation_record,
        merge_explanation_into_enrichment,
    )

    markdown = (body.markdown or "").strip()
    if len(markdown) < 40:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="markdown too short")
    if len(markdown) > 24_000:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="markdown too long")

    result = await db.execute(
        select(Alert).where(Alert.id == alert_id, Alert.tenant_id == current_user.tenant_id)
    )
    alert = result.scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    record = build_explanation_record(markdown, model=body.model, source="contextual_explain")
    new_enrichment = merge_explanation_into_enrichment(alert.enrichment_data, record)
    values: dict = {
        "enrichment_data": new_enrichment,
        "updated_at": datetime.now(UTC),
    }
    if not (alert.ai_summary or "").strip() and record.get("meaning"):
        values["ai_summary"] = str(record["meaning"])[:2_000]
    await db.execute(update(Alert).where(Alert.id == alert_id).values(**values))
    await db.commit()
    await db.refresh(alert)
    return await _single_alert_response(db, alert)


@router.patch("/{alert_id}", response_model=AlertResponse)
async def update_alert(
    alert_id: uuid.UUID,
    request: AlertUpdateRequest,
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:write"))],
    db: DBSession,
) -> AlertResponse:
    """Update alert status, priority, tags, assignment, or case link."""
    result = await db.execute(select(Alert).where(Alert.id == alert_id, Alert.tenant_id == current_user.tenant_id))
    alert = result.scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    previous = {
        "status": getattr(alert, "status", None),
        "priority": getattr(alert, "priority", None),
        "tags": getattr(alert, "tags", None),
        "assigned_to_id": getattr(alert, "assigned_to_id", None),
        "case_id": getattr(alert, "case_id", None),
    }
    updates: dict = {}
    now = datetime.now(UTC)
    if request.status is not None:
        updates["status"] = request.status
        status_lower = request.status.strip().lower()
        base_tags = (
            list(request.tags)
            if request.tags is not None
            else list(getattr(alert, "tags", None) or [])
        )
        if status_lower in ("resolved", "false_positive", "fp", "closed"):
            updates["resolved_at"] = now
            # No resolved_by column in this schema: record a human marker in
            # the existing tags so the Alerts page can tell human decisions
            # from AI/pipeline closure.
            if "resolved_by:human" not in base_tags:
                base_tags.append("resolved_by:human")
                updates["tags"] = base_tags
        else:
            cleaned = [t for t in base_tags if not str(t).startswith("resolved_by:")]
            if request.tags is not None or len(cleaned) != len(base_tags):
                updates["tags"] = cleaned
    if request.priority is not None:
        updates["priority"] = request.priority
    if request.tags is not None:
        updates["tags"] = request.tags
    if request.assigned_to_id is not None:
        updates["assigned_to_id"] = request.assigned_to_id
        updates["assigned_at"] = now
        if alert.first_seen_at is None:
            updates["first_seen_at"] = now
    if request.case_id is not None:
        updates["case_id"] = request.case_id

    if updates:
        updates["updated_at"] = now
        await db.execute(update(Alert).where(Alert.id == alert_id).values(**updates))
        # Best-effort SLA lifecycle events from status / assignment changes.
        try:
            from app.services.sla import ensure_sla_event

            detected_at = alert.first_seen or alert.created_at or alert.event_time
            await ensure_sla_event(
                db,
                tenant_id=current_user.tenant_id,
                alert_id=alert_id,
                severity=alert.severity,
                event_type="detected",
                occurred_at=detected_at,
                metadata={"source": "alert_update"},
            )
            if request.assigned_to_id is not None or request.status in (
                "in_progress",
                "triaging",
                "acknowledged",
            ):
                await ensure_sla_event(
                    db,
                    tenant_id=current_user.tenant_id,
                    alert_id=alert_id,
                    severity=alert.severity,
                    event_type="acknowledged",
                    occurred_at=now,
                    actor_id=current_user.user_id,
                    metadata={"source": "alert_update"},
                )
            new_status = (request.status or "").strip().lower()
            if new_status in {"resolved", "false_positive", "fp"}:
                await ensure_sla_event(
                    db,
                    tenant_id=current_user.tenant_id,
                    alert_id=alert_id,
                    severity=alert.severity,
                    event_type="resolved",
                    occurred_at=now,
                    actor_id=current_user.user_id,
                    metadata={"source": "alert_update", "status": new_status},
                )
            if new_status in {"closed", "false_positive", "fp"}:
                await ensure_sla_event(
                    db,
                    tenant_id=current_user.tenant_id,
                    alert_id=alert_id,
                    severity=alert.severity,
                    event_type="closed",
                    occurred_at=now,
                    actor_id=current_user.user_id,
                    metadata={"source": "alert_update", "status": new_status},
                )
        except Exception:  # noqa: BLE001 — never fail alert updates on SLA side-effects
            logger.exception("sla event write failed for alert %s", alert_id)
        await db.commit()
        await db.refresh(alert)
        await emit_alert_update_events(
            db,
            alert=alert,
            tenant_id=current_user.tenant_id,
            actor_id=str(current_user.user_id),
            actor_label=current_user.email,
            updates=updates,
            previous=previous,
        )

        # Re-evaluate rules for the update — best effort, off the response path.
        #
        # The evaluation runs on a session of its own (``evaluate_alert``), not
        # the request session: ``get_db`` commits and closes the request session
        # when the response finishes, so scheduling the executor on it could
        # silently evaluate nothing.
        try:
            import asyncio as _asyncio
            _asyncio.ensure_future(
                evaluate_alert(
                    alert_id=alert_id,
                    tenant_id=current_user.tenant_id,
                    trigger_type="alert.updated",
                )
            )
        except Exception:  # noqa: BLE001
            pass

    return await _single_alert_response(db, alert)


@router.post("/{alert_id}/reopen", response_model=AlertResponse)
async def reopen_alert(
    alert_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:write"))],
    db: DBSession,
    request: AlertReopenRequest | None = None,
) -> AlertResponse:
    """Reopen an alert closed by AI/pipeline.

    Sets ``status=new``, clears ``resolved_at`` and the AI verdict, removes
    resolution tags and records a human marker so the alert leaves the
    AI-closed audit views and returns to the work queue. The case link and
    dedupe pointers are left untouched.
    """
    result = await db.execute(
        select(Alert).where(Alert.id == alert_id, Alert.tenant_id == current_user.tenant_id)
    )
    alert = result.scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    previous = {
        "status": getattr(alert, "status", None),
        "funnel_stage": getattr(alert, "funnel_stage", None),
        "disposition": getattr(alert, "disposition", None),
        "tags": getattr(alert, "tags", None),
    }
    now = datetime.now(UTC)
    old_tags = [str(t) for t in (getattr(alert, "tags", None) or [])]
    new_tags: list[str] = []
    for tag in old_tags:
        if tag in ("false_positive", "ai_closed", "resolved_by:ai", "resolved_by:system", "resolved_by:rule"):
            continue
        if tag.startswith("resolved_by:") and tag != "resolved_by:human":
            continue
        new_tags.append(tag)
    if "reopened_by_human" not in new_tags:
        new_tags.append("reopened_by_human")

    current_stage = str(getattr(alert, "funnel_stage", "") or "")
    new_stage = current_stage if current_stage in ("triaged", "investigating", "cased", "ready_for_jira", "jira_pushed") else "triaged"

    updates = {
        "status": "new",
        "resolved_at": None,
        "disposition": None,
        "funnel_stage": new_stage,
        "tags": new_tags,
        "updated_at": now,
    }
    await db.execute(update(Alert).where(Alert.id == alert_id).values(**updates))
    try:
        await emit_alert_update_events(
            db,
            alert=alert,
            tenant_id=current_user.tenant_id,
            actor_id=str(current_user.user_id),
            actor_label=current_user.email,
            updates={
                "status": "new",
                "disposition": None,
                "funnel_stage": new_stage,
                "tags": new_tags,
            },
            previous=previous,
        )
    except Exception:  # noqa: BLE001 — ledger is best effort
        logger.exception("reopen ledger write failed for alert %s", alert_id)
    await db.commit()
    await db.refresh(alert)
    return await _single_alert_response(db, alert)


@router.post("/{alert_id}/escalate", response_model=AlertResponse)
async def escalate_alert(
    alert_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:write"))],
    db: DBSession,
) -> AlertResponse:
    """Escalate an alert (raises severity by one level)."""
    severity_ladder = ["info", "low", "medium", "high", "critical"]

    result = await db.execute(select(Alert).where(Alert.id == alert_id, Alert.tenant_id == current_user.tenant_id))
    alert = result.scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    current_idx = severity_ladder.index(alert.severity) if alert.severity in severity_ladder else 2
    new_severity = severity_ladder[min(current_idx + 1, len(severity_ladder) - 1)]

    previous_severity = alert.severity
    await db.execute(update(Alert).where(Alert.id == alert_id).values(severity=new_severity, updated_at=datetime.now(UTC)))
    await db.commit()
    await db.refresh(alert)
    await emit_alert_escalation(
        db,
        alert=alert,
        tenant_id=current_user.tenant_id,
        actor_id=str(current_user.user_id),
        actor_label=current_user.email,
        previous_severity=previous_severity,
    )

    return await _single_alert_response(db, alert)


@router.post("/{alert_id}/claim", response_model=AlertResponse)
async def claim_alert_endpoint(
    alert_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:write"))],
    db: TenantDBSession,
) -> AlertResponse:
    """Atomically claim an unassigned alert for the current user.

    Returns ``409 Conflict`` if the alert is already assigned to someone
    else — the claim is a compare-and-set on ``assigned_to_id``, so two
    analysts racing for the same alert never both win.
    """
    try:
        alert = await claim_alert(
            db,
            alert_id=alert_id,
            tenant_id=current_user.tenant_id,
            user_id=current_user.user_id,
        )
    except AlertNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except AlertAlreadyClaimedError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    return await _single_alert_response(db, alert)


@router.post("/{alert_id}/snooze", response_model=AlertResponse)
async def snooze_alert(
    alert_id: uuid.UUID,
    body: AlertSnoozeRequest,
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:write"))],
    db: TenantDBSession,
) -> AlertResponse:
    """Defer an alert for a fixed window from the mobile responder PWA.

    Either ``duration_minutes`` or ``until`` must be supplied. The alert
    re-surfaces in the queue once ``snoozed_until`` is in the past.
    """
    from datetime import timedelta

    if body.duration_minutes is None and body.until is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Either duration_minutes or until must be provided",
        )

    if body.until is not None:
        snoozed_until = body.until.astimezone(UTC) if body.until.tzinfo else body.until.replace(tzinfo=UTC)
    else:
        if (body.duration_minutes or 0) <= 0 or (body.duration_minutes or 0) > 60 * 24 * 30:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="duration_minutes must be between 1 and 43200 (30 days)",
            )
        snoozed_until = datetime.now(UTC) + timedelta(minutes=body.duration_minutes or 0)

    result = await db.execute(select(Alert).where(Alert.id == alert_id, Alert.tenant_id == current_user.tenant_id))
    alert = result.scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    await db.execute(
        update(Alert)
        .where(Alert.id == alert_id)
        .values(
            snoozed_until=snoozed_until,
            snoozed_by_id=current_user.user_id,
            updated_at=datetime.now(UTC),
        )
    )
    await db.commit()
    await db.refresh(alert)

    return await _single_alert_response(db, alert)
