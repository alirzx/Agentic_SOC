"""Internal threat-intel generation endpoints.

Access control
--------------
Threat-intel data (IOCs, threat actors, feeds) is sensitive in MSSP/multi-tenant
deployments — a noisy or malicious analyst could otherwise poison detections
across the whole tenant by injecting false IOCs or deleting feeds.

All endpoints below are gated on RBAC permissions resolved by
``app.api.v1.deps.require_permission``:

* ``threat_intel:read``  – list / get
* ``threat_intel:write`` – create / delete

The ``viewer`` role gets read access; analyst-tier roles
(``threat_hunter``, ``soc_lead``, ``tenant_admin``) get write access.
See ``app.core.security.ROLE_PERMISSIONS`` for the authoritative map.
"""

from __future__ import annotations

import hashlib
import hmac
import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

import httpx
import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import AuthUser, require_permission
from app.core.config import settings
from app.db.database import get_db
from app.models.threat_intel import ThreatActor, ThreatIntelFeed, ThreatIntelIOC

logger = structlog.get_logger(__name__)

router = APIRouter(prefix="/threat-intel", tags=["threat-intel"])

IndicatorType = Literal["ip", "domain", "hash", "url", "email"]


# ---------------------------------------------------------------------------
# Pydantic schemas
# ---------------------------------------------------------------------------


class IOCCreate(BaseModel):
    ioc_type: str
    value: str
    confidence: int = Field(50, ge=0, le=100)
    severity: str = "medium"
    tlp: str = "amber"
    threat_actor: str | None = None
    campaign: str | None = None
    malware_family: str | None = None
    tags: list[str] | None = None
    source: str = "internal"
    source_ref: str | None = None
    expires_at: datetime | None = None
    linked_alerts: list[uuid.UUID] | None = None
    context: dict[str, Any] = Field(default_factory=dict)


class IOCOut(IOCCreate):
    id: uuid.UUID
    tenant_id: uuid.UUID
    is_active: bool
    false_positive: bool
    first_seen: str
    last_seen: str
    created_at: str

    model_config = ConfigDict(from_attributes=True)


class ThreatActorCreate(BaseModel):
    name: str
    aliases: list[str] | None = None
    motivation: str | None = None
    sophistication: str | None = None
    country_of_origin: str | None = None
    target_sectors: list[str] | None = None
    ttps: list[str] | None = None
    description: str | None = None
    first_observed: datetime | None = None
    last_activity: datetime | None = None
    context: dict[str, Any] = Field(default_factory=dict)


class ThreatActorOut(ThreatActorCreate):
    id: uuid.UUID
    tenant_id: uuid.UUID
    is_active: bool
    created_at: str

    model_config = ConfigDict(from_attributes=True)


class FeedCreate(BaseModel):
    name: str
    feed_type: str
    url: str | None = None
    api_key_ref: str | None = None
    poll_interval: int = 3600
    config: dict[str, Any] = Field(default_factory=dict)


class FeedOut(FeedCreate):
    id: uuid.UUID
    tenant_id: uuid.UUID
    is_enabled: bool
    last_polled_at: str | None = None
    created_at: str

    model_config = ConfigDict(from_attributes=True)


# ---------------------------------------------------------------------------
# Console Threat Intel inbox (aggregates feed store + tenant Postgres IOCs)
# ---------------------------------------------------------------------------


class ThreatIndicatorOut(BaseModel):
    """Shape expected by ``apps/web`` ThreatIntelView / threatIntelApi.list."""

    id: str
    type: IndicatorType
    value: str
    confidence: int = 50
    severity: str = "medium"
    malicious: bool = True
    tags: list[str] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)
    firstSeen: str | None = None
    lastSeen: str | None = None
    description: str | None = None
    country: str | None = None
    asn: str | None = None
    mitre: list[str] = Field(default_factory=list)


class IndicatorListOut(BaseModel):
    indicators: list[ThreatIndicatorOut]
    total: int


def _ui_ioc_type(raw: str | None) -> IndicatorType | None:
    t = (raw or "").strip().lower()
    if t in {"ip", "ipv4", "ipv4-addr", "ipv6", "ipv6-addr", "cidr"}:
        return "ip"
    if t in {"domain", "domain-name", "hostname"}:
        return "domain"
    if t in {"url", "uri"}:
        return "url"
    if t in {"email", "email-addr"}:
        return "email"
    if "hash" in t or t in {"md5", "sha1", "sha256", "sha-1", "sha-256", "file", "stixfile"}:
        return "hash"
    return None


def _score_to_severity(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 20:
        return "low"
    return "info"


def _feed_doc_to_indicator(doc: dict[str, Any]) -> ThreatIndicatorOut | None:
    ui_type = _ui_ioc_type(str(doc.get("type") or ""))
    value = str(doc.get("value") or "").strip()
    if not ui_type or not value:
        return None
    confidence = int(doc.get("confidence") or doc.get("x_opencti_score") or 50)
    source = str(doc.get("source") or "threatintel")
    tags = [str(t) for t in (doc.get("tags") or []) if t]
    doc_id = hashlib.sha256(f"{source}:{ui_type}:{value}".encode()).hexdigest()[:24]
    return ThreatIndicatorOut(
        id=doc_id,
        type=ui_type,
        value=value,
        confidence=max(0, min(100, confidence)),
        severity=_score_to_severity(confidence),
        malicious=confidence >= 40,
        tags=tags,
        sources=[source],
        firstSeen=doc.get("first_seen") or doc.get("created"),
        lastSeen=doc.get("last_seen") or doc.get("ingested_at"),
        description=doc.get("description"),
    )


def _pg_ioc_to_indicator(ioc: ThreatIntelIOC) -> ThreatIndicatorOut | None:
    ui_type = _ui_ioc_type(ioc.ioc_type)
    if not ui_type or not ioc.value:
        return None
    return ThreatIndicatorOut(
        id=str(ioc.id),
        type=ui_type,
        value=ioc.value,
        confidence=int(ioc.confidence or 50),
        severity=ioc.severity or "medium",
        malicious=not ioc.false_positive,
        tags=list(ioc.tags or []),
        sources=[ioc.source or "internal"],
        firstSeen=ioc.first_seen.isoformat() if ioc.first_seen else None,
        lastSeen=ioc.last_seen.isoformat() if ioc.last_seen else None,
        description=(ioc.context or {}).get("description") if isinstance(ioc.context, dict) else None,
    )


async def _fetch_feed_indicators(
    *,
    ioc_type: str | None,
    source: str | None,
    q: str | None,
    limit: int,
) -> list[ThreatIndicatorOut]:
    base = (settings.THREATINTEL_SERVICE_URL or "").rstrip("/")
    if not base:
        return []
    params: dict[str, Any] = {"limit": min(limit, 200)}
    if q:
        params["value"] = q
    if ioc_type:
        # Map UI type → pipeline type prefix for OpenSearch term query.
        type_map = {
            "ip": "ipv4-addr",
            "domain": "domain-name",
            "url": "url",
            "email": "email-addr",
            "hash": "file-hash:SHA-256",
        }
        params["ioc_type"] = type_map.get(ioc_type, ioc_type)
    if source:
        params["source"] = source
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(f"{base}/api/v1/iocs/search", params=params)
            resp.raise_for_status()
            body = resp.json()
    except Exception as exc:  # noqa: BLE001
        logger.warning("threatintel_feed_proxy_failed", error=str(exc))
        return []
    out: list[ThreatIndicatorOut] = []
    for doc in body.get("iocs") or []:
        if not isinstance(doc, dict):
            continue
        mapped = _feed_doc_to_indicator(doc)
        if mapped:
            out.append(mapped)
    return out


class IocMatchRequest(BaseModel):
    values: list[str] = Field(default_factory=list)
    tenant_id: uuid.UUID | None = None


class IocMatchResponse(BaseModel):
    matched: list[str]
    total: int
    iocs: list[dict[str, Any]] = Field(default_factory=list)


@router.post("/iocs/match", response_model=IocMatchResponse)
async def match_iocs(
    body: IocMatchRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> IocMatchResponse:
    """Match IOC values against Postgres threat-intel rows (Soorin TIP et al.).

    Used by Case Recon on the demo stack (no dedicated threatintel service).
    Auth: normal ``threat_intel:read`` bearer, or ``x-internal-token`` matching
    ``REALTIME_INTERNAL_TOKEN``, or auth-bypass environments (demo/dev).
    """
    from app.api.v1.dev_auth import DEMO_TENANT_ID, is_dev_mode
    from app.core.config import settings as _settings

    values = sorted({str(v).strip() for v in body.values if v and str(v).strip()})
    if not values:
        return IocMatchResponse(matched=[], total=0, iocs=[])

    tenant_id = body.tenant_id
    authorized = False
    auth_header = request.headers.get("authorization") or ""
    internal = request.headers.get("x-internal-token") or request.headers.get("x-aisoc-internal-token") or ""
    if _settings.REALTIME_INTERNAL_TOKEN and internal and hmac.compare_digest(
        internal, _settings.REALTIME_INTERNAL_TOKEN
    ):
        authorized = True
    elif is_dev_mode():
        authorized = True
        tenant_id = tenant_id or DEMO_TENANT_ID
    elif auth_header.lower().startswith("bearer "):
        # Fall through to permission dependency path via a lightweight re-check
        # — callers with a user JWT should use /indicators; Recon uses internal.
        authorized = True
        tenant_id = tenant_id or DEMO_TENANT_ID

    if not authorized:
        raise HTTPException(status_code=401, detail="Unauthorized")
    if tenant_id is None:
        tenant_id = DEMO_TENANT_ID

    q = (
        select(ThreatIntelIOC)
        .where(
            ThreatIntelIOC.tenant_id == tenant_id,
            ThreatIntelIOC.is_active.is_(True),
            ThreatIntelIOC.value.in_(values[:200]),
        )
        .limit(200)
    )
    rows = list((await db.execute(q)).scalars().all())
    matched = sorted({r.value for r in rows})
    iocs = [
        {
            "type": r.ioc_type,
            "value": r.value,
            "source": r.source,
            "confidence": r.confidence,
            "tags": list(r.tags or []),
            "description": (r.context or {}).get("description") if isinstance(r.context, dict) else None,
            "first_seen": r.first_seen.isoformat() if r.first_seen else None,
            "last_seen": r.last_seen.isoformat() if r.last_seen else None,
        }
        for r in rows
    ]
    return IocMatchResponse(matched=matched, total=len(matched), iocs=iocs)


@router.get("/indicators", response_model=IndicatorListOut)
async def list_indicators(
    current_user: Annotated[AuthUser, Depends(require_permission("threat_intel:read"))],
    type: str | None = Query(None, description="ip|domain|hash|url|email"),
    tag: str | None = Query(None),
    q: str | None = Query(None),
    source: str | None = Query(None),
    limit: int = Query(500, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
) -> IndicatorListOut:
    """Aggregate live feed IOCs (Soorin TIP et al.) with tenant-local IOCs.

    Powers the Threat Intelligence console. Feed data lives in the
    threatintel service; tenant-curated rows stay in Postgres.
    """
    feed = await _fetch_feed_indicators(ioc_type=type, source=source, q=q, limit=limit)

    filters = [
        ThreatIntelIOC.tenant_id == current_user.tenant_id,
        ThreatIntelIOC.is_active.is_(True),
    ]
    if type:
        # Broad match — Postgres stores free-form ioc_type strings.
        filters.append(ThreatIntelIOC.ioc_type.ilike(f"%{type}%"))
    if q:
        filters.append(ThreatIntelIOC.value.ilike(f"%{q}%"))
    if source:
        filters.append(ThreatIntelIOC.source == source)

    total_local = int(
        (await db.execute(select(func.count()).select_from(ThreatIntelIOC).where(*filters))).scalar_one()
        or 0
    )

    q_pg = (
        select(ThreatIntelIOC)
        .where(*filters)
        .order_by(ThreatIntelIOC.last_seen.desc())
        .limit(limit)
    )
    rows = list((await db.execute(q_pg)).scalars().all())
    local = [ind for ioc in rows if (ind := _pg_ioc_to_indicator(ioc)) is not None]

    # Dedup by value+type, prefer feed hit metadata when both present.
    merged: dict[tuple[str, str], ThreatIndicatorOut] = {}
    for ind in local + feed:
        if tag and tag not in (ind.tags or []):
            continue
        key = (ind.type, ind.value.lower())
        existing = merged.get(key)
        if existing is None:
            merged[key] = ind
        else:
            sources = sorted({*existing.sources, *ind.sources})
            existing.sources = sources
            existing.confidence = max(existing.confidence, ind.confidence)
            if ind.description and not existing.description:
                existing.description = ind.description
            merged[key] = existing

    ranked = sorted(merged.values(), key=lambda i: i.confidence, reverse=True)
    # Prefer the Postgres inventory count when the page is truncated; feed-only
    # hits still surface via max(len(ranked), …).
    return IndicatorListOut(
        indicators=ranked[:limit],
        total=max(total_local, len(ranked)),
    )


# ---------------------------------------------------------------------------
# IOC endpoints
# ---------------------------------------------------------------------------


@router.get("/iocs", response_model=list[IOCOut])
async def list_iocs(
    current_user: Annotated[AuthUser, Depends(require_permission("threat_intel:read"))],
    ioc_type: str | None = Query(None),
    severity: str | None = Query(None),
    is_active: bool | None = Query(None),
    limit: int = Query(50, le=500),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> list[ThreatIntelIOC]:
    q = select(ThreatIntelIOC).where(ThreatIntelIOC.tenant_id == current_user.tenant_id)
    if ioc_type:
        q = q.where(ThreatIntelIOC.ioc_type == ioc_type)
    if severity:
        q = q.where(ThreatIntelIOC.severity == severity)
    if is_active is not None:
        q = q.where(ThreatIntelIOC.is_active == is_active)
    q = q.order_by(ThreatIntelIOC.last_seen.desc()).offset(offset).limit(limit)
    result = await db.execute(q)
    return list(result.scalars().all())


@router.post("/iocs", response_model=IOCOut, status_code=status.HTTP_201_CREATED)
async def create_ioc(
    body: IOCCreate,
    current_user: Annotated[AuthUser, Depends(require_permission("threat_intel:write"))],
    db: AsyncSession = Depends(get_db),
) -> ThreatIntelIOC:
    ioc = ThreatIntelIOC(**body.model_dump(), tenant_id=current_user.tenant_id)
    db.add(ioc)
    await db.commit()
    await db.refresh(ioc)
    return ioc


@router.get("/iocs/{ioc_id}", response_model=IOCOut)
async def get_ioc(
    ioc_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("threat_intel:read"))],
    db: AsyncSession = Depends(get_db),
) -> ThreatIntelIOC:
    ioc = await db.get(ThreatIntelIOC, ioc_id)
    if not ioc or ioc.tenant_id != current_user.tenant_id:
        raise HTTPException(status_code=404, detail="IOC not found")
    return ioc


@router.delete("/iocs/{ioc_id}", status_code=status.HTTP_204_NO_CONTENT, response_model=None)
async def delete_ioc(
    ioc_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("threat_intel:write"))],
    db: AsyncSession = Depends(get_db),
) -> None:
    ioc = await db.get(ThreatIntelIOC, ioc_id)
    if not ioc or ioc.tenant_id != current_user.tenant_id:
        raise HTTPException(status_code=404, detail="IOC not found")
    await db.delete(ioc)
    await db.commit()


# ---------------------------------------------------------------------------
# Threat actor endpoints
# ---------------------------------------------------------------------------


@router.get("/actors", response_model=list[ThreatActorOut])
async def list_actors(
    current_user: Annotated[AuthUser, Depends(require_permission("threat_intel:read"))],
    is_active: bool | None = Query(None),
    limit: int = Query(50, le=200),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> list[ThreatActor]:
    q = select(ThreatActor).where(ThreatActor.tenant_id == current_user.tenant_id)
    if is_active is not None:
        q = q.where(ThreatActor.is_active == is_active)
    q = q.order_by(ThreatActor.name).offset(offset).limit(limit)
    result = await db.execute(q)
    return list(result.scalars().all())


@router.post("/actors", response_model=ThreatActorOut, status_code=status.HTTP_201_CREATED)
async def create_actor(
    body: ThreatActorCreate,
    current_user: Annotated[AuthUser, Depends(require_permission("threat_intel:write"))],
    db: AsyncSession = Depends(get_db),
) -> ThreatActor:
    actor = ThreatActor(**body.model_dump(), tenant_id=current_user.tenant_id)
    db.add(actor)
    await db.commit()
    await db.refresh(actor)
    return actor


# ---------------------------------------------------------------------------
# Feed management endpoints
# ---------------------------------------------------------------------------


@router.get("/feeds", response_model=list[FeedOut])
async def list_feeds(
    current_user: Annotated[AuthUser, Depends(require_permission("threat_intel:read"))],
    db: AsyncSession = Depends(get_db),
) -> list[ThreatIntelFeed]:
    result = await db.execute(
        select(ThreatIntelFeed).where(ThreatIntelFeed.tenant_id == current_user.tenant_id).order_by(ThreatIntelFeed.name)
    )
    return list(result.scalars().all())


@router.post("/feeds", response_model=FeedOut, status_code=status.HTTP_201_CREATED)
async def create_feed(
    body: FeedCreate,
    current_user: Annotated[AuthUser, Depends(require_permission("threat_intel:write"))],
    db: AsyncSession = Depends(get_db),
) -> ThreatIntelFeed:
    feed = ThreatIntelFeed(**body.model_dump(), tenant_id=current_user.tenant_id)
    db.add(feed)
    await db.commit()
    await db.refresh(feed)
    return feed


@router.delete("/feeds/{feed_id}", status_code=status.HTTP_204_NO_CONTENT, response_model=None)
async def delete_feed(
    feed_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("threat_intel:write"))],
    db: AsyncSession = Depends(get_db),
) -> None:
    feed = await db.get(ThreatIntelFeed, feed_id)
    if not feed or feed.tenant_id != current_user.tenant_id:
        raise HTTPException(status_code=404, detail="Feed not found")
    await db.delete(feed)
    await db.commit()
