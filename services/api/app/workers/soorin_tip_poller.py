"""Soorin TIP feed poller — writes IOCs into Postgres for the demo/API stack.

The full ``services/threatintel`` OpenSearch pipeline is optional and not part
of ``docker-compose.demo.yml``. This worker keeps Threat Intel + Case Recon
working on the slim demo profile by polling the license feed and upserting
rows into ``threat_intel_iocs``.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import redis.asyncio as aioredis
from sqlalchemy import select

from app.api.v1.dev_auth import DEMO_TENANT_ID
from app.core.config import settings
from app.db.database import AsyncSessionLocal
from app.models.tenant import Tenant
from app.models.threat_intel import ThreatIntelIOC
from app.services.soorin_tip_client import SoorinTipClient

logger = logging.getLogger(__name__)

_TYPE_TO_PG: dict[str, str] = {
    "ipv4-addr": "ip",
    "ipv6-addr": "ip",
    "domain-name": "domain",
    "url": "url",
    "email-addr": "email",
    "file-hash:MD5": "file_hash_md5",
    "file-hash:SHA-1": "file_hash_sha1",
    "file-hash:SHA-256": "file_hash_sha256",
}

_TLP_TO_PG: dict[str, str] = {
    "red": "red",
    "amber": "amber",
    "green": "green",
    "clear": "white",
    "white": "white",
}


def _severity(confidence: int) -> str:
    if confidence >= 80:
        return "critical"
    if confidence >= 60:
        return "high"
    if confidence >= 40:
        return "medium"
    if confidence >= 20:
        return "low"
    return "info"


def _parse_dt(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    text = str(value).strip()
    if not text:
        return None
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        return datetime.fromisoformat(text)
    except ValueError:
        return None


async def poll_once(
    *,
    backfill_days: int | None = None,
    window_hours: int | None = None,
    max_pages: int | None = None,
    tenant_ids: list[UUID] | None = None,
) -> dict[str, Any]:
    """Fetch Soorin TIP indicators and upsert into Postgres.

    First run walks ``backfill_days`` (~90). Later 24h ticks pass
    ``window_hours=24`` and page through every TIP page in that window
    (upstream often returns ~100 IOCs/page — never stop after one page).
    """
    if not settings.SOORIN_TIP_API_KEY:
        logger.info("soorin_tip.skip reason=no_api_key")
        return {"skipped": True, "reason": "no_api_key"}

    redis = aioredis.from_url(str(settings.REDIS_URL), decode_responses=False)
    client = SoorinTipClient(
        base_url=settings.SOORIN_TIP_URL,
        api_key=settings.SOORIN_TIP_API_KEY,
        redis=redis,
    )
    try:
        cursor = await client.load_cursor()
        backfill_done = bool(cursor and cursor.get("backfill_complete") == "True")
        if window_hours is None and backfill_days is None:
            if backfill_done or cursor is not None:
                window_hours = int(settings.SOORIN_TIP_WINDOW_HOURS or 24)
                backfill_days_arg: int | None = None
            else:
                window_hours = None
                backfill_days_arg = int(settings.SOORIN_TIP_BACKFILL_DAYS or 90)
        else:
            backfill_days_arg = backfill_days

        iocs, fetch_stats = await client.iter_indicators(
            max_pages=max_pages or settings.SOORIN_TIP_MAX_PAGES_PER_RUN,
            backfill_days=backfill_days_arg,
            window_hours=window_hours,
            resume=True,
        )
    finally:
        await redis.aclose()

    if not iocs:
        logger.info("soorin_tip.empty", **{k: v for k, v in fetch_stats.items() if k != "cursor"})
        return {"fetched": 0, "upserted": 0, **fetch_stats}

    upserted = 0
    async with AsyncSessionLocal() as db:
        if tenant_ids is None:
            # Org-wide TIP feed — fan out to every active workspace so switching
            # from Demo → CAO (etc.) still shows the same ingested indicators.
            rows = (
                await db.execute(select(Tenant.id).where(Tenant.is_active.is_(True)))
            ).scalars().all()
            tenants = list(rows) or [DEMO_TENANT_ID]
        else:
            tenants = tenant_ids
        for tenant_id in tenants:
            for raw in iocs:
                pg_type = _TYPE_TO_PG.get(str(raw.get("type") or ""))
                value = str(raw.get("value") or "").strip()
                if not pg_type or not value:
                    continue
                confidence = int(raw.get("confidence") or 50)
                first_seen = _parse_dt(raw.get("first_seen") or raw.get("created")) or datetime.now(UTC)
                last_seen = _parse_dt(raw.get("last_seen")) or datetime.now(UTC)
                tlp = _TLP_TO_PG.get(str(raw.get("tlp") or "amber").lower(), "amber")
                tags = [str(t) for t in (raw.get("tags") or []) if t][:50]
                ctx = {
                    "description": raw.get("description"),
                    "x_opencti_score": raw.get("x_opencti_score"),
                    "indicator_types": raw.get("indicator_types") or [],
                    "revoked": bool(raw.get("revoked")),
                }
                existing = (
                    await db.execute(
                        select(ThreatIntelIOC).where(
                            ThreatIntelIOC.tenant_id == tenant_id,
                            ThreatIntelIOC.ioc_type == pg_type,
                            ThreatIntelIOC.value == value,
                        )
                    )
                ).scalar_one_or_none()
                if existing is None:
                    db.add(
                        ThreatIntelIOC(
                            tenant_id=tenant_id,
                            ioc_type=pg_type,
                            value=value,
                            confidence=max(0, min(100, confidence)),
                            severity=_severity(confidence),
                            tlp=tlp,
                            tags=tags or None,
                            source="soorin-tip",
                            source_ref=str(raw.get("source_ref") or "")[:500] or None,
                            first_seen=first_seen,
                            last_seen=last_seen,
                            is_active=True,
                            false_positive=False,
                            context=ctx,
                        )
                    )
                else:
                    existing.confidence = max(0, min(100, confidence))
                    existing.severity = _severity(confidence)
                    existing.tlp = tlp
                    existing.tags = tags or None
                    existing.source = "soorin-tip"
                    existing.source_ref = str(raw.get("source_ref") or "")[:500] or None
                    existing.last_seen = last_seen
                    existing.is_active = True
                    existing.context = ctx
                upserted += 1
                if upserted % 200 == 0:
                    await db.commit()
        await db.commit()

    stats = {"fetched": len(iocs), "upserted": upserted, "tenants": len(tenants), **fetch_stats}
    logger.info("soorin_tip.ingested", **{k: v for k, v in stats.items() if k != "cursor"})
    return stats


async def run_forever(*, stop_event: asyncio.Event | None = None) -> None:
    """Poll on boot, then every ``SOORIN_TIP_POLL_INTERVAL`` seconds."""
    interval = max(60, int(settings.SOORIN_TIP_POLL_INTERVAL or 86400))
    logger.info("soorin_tip.worker_started interval=%ds", interval)

    # Immediate first pass so operators don't wait a full day.
    try:
        await poll_once()
    except Exception:  # noqa: BLE001
        logger.exception("soorin_tip.initial_poll_failed")

    while True:
        if stop_event is not None and stop_event.is_set():
            break
        try:
            await asyncio.sleep(interval)
        except asyncio.CancelledError:
            break
        if stop_event is not None and stop_event.is_set():
            break
        try:
            await poll_once()
        except asyncio.CancelledError:
            break
        except Exception:  # noqa: BLE001
            logger.exception("soorin_tip.poll_failed")
