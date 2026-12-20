"""APScheduler wrapper for weekly Splunk SIEM inventory refresh."""

from __future__ import annotations

import os

import structlog
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger

from .inventory import refresh_all_enabled

logger = structlog.get_logger()

# Default: Sunday 03:15 UTC — low-traffic window for discovery SPLs.
_DEFAULT_CRON = os.getenv("AISOC_SPLUNK_INVENTORY_CRON", "15 3 * * 0").strip() or "15 3 * * 0"

_scheduler: AsyncIOScheduler | None = None


async def start_inventory_scheduler() -> None:
    global _scheduler
    if os.getenv("AISOC_SPLUNK_INVENTORY_DISABLE", "").strip().lower() in {"1", "true", "yes"}:
        logger.info("siem_inventory.scheduler.disabled", reason="AISOC_SPLUNK_INVENTORY_DISABLE")
        return
    if _scheduler is not None and _scheduler.running:
        return
    _scheduler = AsyncIOScheduler()
    _scheduler.add_job(
        func=_tick,
        trigger=CronTrigger.from_crontab(_DEFAULT_CRON),
        id="splunk-siem-inventory",
        name="Weekly Splunk SIEM inventory",
        replace_existing=True,
        max_instances=1,
        coalesce=True,
    )
    _scheduler.start()
    logger.info("siem_inventory.scheduler.started", cron=_DEFAULT_CRON)


async def stop_inventory_scheduler() -> None:
    global _scheduler
    if _scheduler is not None and _scheduler.running:
        _scheduler.shutdown(wait=False)
        logger.info("siem_inventory.scheduler.stopped")
    _scheduler = None


async def _tick() -> None:
    try:
        result = await refresh_all_enabled()
        logger.info(
            "siem_inventory.tick_complete",
            refreshed=result.get("refreshed"),
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("siem_inventory.tick_failed", error=type(exc).__name__)
