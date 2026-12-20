"""Background worker loop: run one correlation cycle per tenant, forever.

The engine is tenant-scoped by construction (every query carries
``tenant_id``), so the worker enumerates tenants from the alert table rather
than keeping a tenant list of its own. That keeps onboarding a tenant free of
scheduler bookkeeping: the first alert makes it eligible.
"""

from __future__ import annotations

import asyncio
import contextlib
import uuid

import structlog

from app.core.config import settings
from app.db import create_pool
from app.safe_db import SafeDbUnavailableError, safe_fetch, tenant_db_scope
from app.services.case_client import CaseClient
from app.services.engine import CorrelationEngine
from app.services.graph import GraphProjector
from app.services.worker_status import CorrelationWorkerStatusStore

logger = structlog.get_logger()


async def active_tenants(pool) -> list[uuid.UUID]:
    """Fetch all tenants with recent alerts, with error resilience."""
    rows = await safe_fetch(
        pool,
        """
        SELECT tenant_id
          FROM (
            SELECT DISTINCT tenant_id
              FROM alerts
             WHERE created_at >= now() - make_interval(hours => $1)
            UNION
            SELECT DISTINCT controls.tenant_id
              FROM correlation_tenant_controls controls
             JOIN correlation_rebuild_jobs jobs
               ON jobs.id = controls.reset_job_id
              AND jobs.tenant_id = controls.tenant_id
             WHERE controls.worker_paused = true
               AND jobs.state IN ('queued','running')
          ) tenants
         ORDER BY tenant_id
        """,
        settings.lookback_hours,
        operation_name="active_tenants",
    )
    return [row["tenant_id"] for row in rows]


class CorrelationWorker:
    def __init__(self, pool, *, graph: GraphProjector | None = None) -> None:
        self._pool = pool
        self._graph = graph
        self._stop = asyncio.Event()
        self._status_store = CorrelationWorkerStatusStore(
            pool,
            instance_id=settings.instance_id,
        )
        self._cycle_running = False

    async def mark_lifecycle_start(self) -> bool:
        """Publish startup or intentionally-disabled state before polling."""
        return await self._status_store.mark_started(
            owner=settings.owner,
            worker_enabled=settings.worker_enabled,
            poll_seconds=settings.poll_interval_seconds,
            lookback_hours=settings.lookback_hours,
            runtime_config=settings.runtime_case_config(),
        )

    async def mark_lifecycle_stop(self) -> bool:
        """Publish graceful shutdown state if the database remains reachable."""
        return await self._status_store.mark_stopped()

    def stop(self) -> None:
        """Signal the worker to stop gracefully.
        
        The worker will complete the current cycle before exiting.
        """
        self._stop.set()

    async def run_cycle(self) -> list[dict]:
        if self._cycle_running:
            return [{"status": "skipped", "reason": "cycle_in_progress"}]
        self._cycle_running = True
        results: list[dict] = []
        tenant_failures = 0
        await self._status_store.mark_cycle_started(
            runtime_config=settings.runtime_case_config()
        )

        heartbeat_stop = asyncio.Event()

        async def heartbeat_loop() -> None:
            interval = max(1, min(30, int(settings.poll_interval_seconds)))
            while not heartbeat_stop.is_set():
                await self._status_store.mark_cycle_heartbeat()
                try:
                    await asyncio.wait_for(heartbeat_stop.wait(), timeout=interval)
                except TimeoutError:
                    continue

        heartbeat_task = asyncio.create_task(heartbeat_loop(), name="correlation-cycle-heartbeat")

        try:
            tenants = await active_tenants(self._pool)
        except Exception as exc:  # noqa: BLE001 — DB outages must become explicit cycle failures
            heartbeat_stop.set()
            heartbeat_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await heartbeat_task
            self._cycle_running = False
            sanitized = str(exc).replace("\r", " ").replace("\n", " ")[:200]
            await self._status_store.mark_cycle_failed(sanitized)
            logger.error(
                "worker.cycle_failed",
                operation="active_tenants",
                error_type=type(exc).__name__,
                error=sanitized,
            )
            raise

        for tenant_index, tenant_id in enumerate(tenants):
            if self._stop.is_set():
                heartbeat_stop.set()
                await self._status_store.mark_cycle_completed(
                    tenant_failures=tenant_failures,
                    error="worker shutdown requested during cycle",
                )
                self._cycle_running = False
                heartbeat_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await heartbeat_task
                return results

            # Create a fresh client for each tenant to prevent connection pool exhaustion.
            # Reusing one client across many tenants can cause asyncio selector buffer errors
            # after the pool reaches capacity.
            try:
                async with CaseClient() as client:
                    engine = CorrelationEngine(self._pool, graph=self._graph, case_client=client)
                    try:
                        tenant_timeout = min(
                            settings.cycle_timeout_seconds,
                            30 if self._stop.is_set() else settings.cycle_timeout_seconds,
                        )
                        async with asyncio.timeout(tenant_timeout):
                            result = await engine.run_once(tenant_id)
                    except TimeoutError:
                        tenant_failures += 1
                        detail = f"correlation cycle timed out after {settings.cycle_timeout_seconds}s"
                        await self._status_store.mark_tenant_failed(tenant_id, detail)
                        logger.warning(
                            "worker.tenant_cycle_timeout",
                            tenant=str(tenant_id),
                            timeout_seconds=settings.cycle_timeout_seconds,
                        )
                        results.append({"tenant_id": str(tenant_id), "status": "failed", "error": detail})
                        await asyncio.sleep(0)
                        continue
                result_dict = result.as_dict()
                internal_errors = int(result_dict.get("errors") or 0)
                if internal_errors:
                    tenant_failures += 1
                    detail = f"engine reported {internal_errors} internal cycle error(s)"
                    await self._status_store.mark_tenant_failed(tenant_id, detail)
                    result_dict["status"] = "degraded"
                    result_dict["error"] = detail
                else:
                    await self._status_store.mark_tenant_success(
                        tenant_id,
                        alerts_claimed=int(result_dict.get("claimed") or 0),
                        cases_created=int(result_dict.get("cases_created") or 0),
                        cases_reused=int(result_dict.get("cases_reused") or 0),
                    )
                    result_dict["status"] = "healthy"
                results.append(result_dict)
            except Exception as exc:  # noqa: BLE001 — one tenant must not stall the rest
                tenant_failures += 1
                sanitized = str(exc).replace("\r", " ").replace("\n", " ")[:200]
                await self._status_store.mark_tenant_failed(tenant_id, sanitized)
                logger.warning(
                    "worker.tenant_failed",
                    tenant=str(tenant_id),
                    error_type=type(exc).__name__,
                    error=sanitized,
                )
                await asyncio.sleep(0)
                results.append(
                    {
                        "tenant_id": str(tenant_id),
                        "status": "failed",
                        "error": sanitized,
                    }
                )

        failure_detail = (
            f"{tenant_failures} tenant cycle(s) failed"
            if tenant_failures
            else None
        )
        await self._status_store.mark_cycle_completed(
            tenant_failures=tenant_failures,
            error=failure_detail,
        )
        heartbeat_stop.set()
        heartbeat_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await heartbeat_task
        self._cycle_running = False
        return results

    async def next_poll_seconds(self, *, cycle_claimed: bool = False) -> float:
        if cycle_claimed:
            return max(1.0, float(settings.busy_poll_interval_seconds))
        try:
            tenant_ids = await active_tenants(self._pool)
            for tenant_id in tenant_ids:
                async with tenant_db_scope(tenant_id):
                    rows = await safe_fetch(
                        self._pool,
                        """
                        WITH pending_work AS (
                            SELECT 1 AS work_kind
                              FROM correlation_tenant_controls controls
                              JOIN correlation_rebuild_jobs jobs
                                ON jobs.id=controls.reset_job_id
                               AND jobs.tenant_id=controls.tenant_id
                             WHERE controls.worker_paused=true
                               AND jobs.state IN ('queued','running')
                               AND controls.tenant_id=$3

                            UNION ALL

                            SELECT 1
                              FROM correlation_rebuild_items rebuild_items
                             WHERE rebuild_items.tenant_id=$3
                               AND (
                                    rebuild_items.state='pending'
                                    OR (rebuild_items.state='claimed'
                                        AND rebuild_items.lease_expires_at < now())
                               )

                            UNION ALL

                            SELECT 1
                              FROM correlation_reassessment_queue reassessment
                             WHERE reassessment.tenant_id=$3
                               AND reassessment.state IN ('pending','claimed')
                               AND (
                                    reassessment.state='pending'
                                    OR reassessment.claimed_at < now() - make_interval(mins => $1)
                               )

                            UNION ALL

                            SELECT 1
                              FROM case_entity_rebuild_queue entity_queue
                             WHERE entity_queue.tenant_id=$3

                            UNION ALL

                            SELECT 1
                              FROM alerts alert
                             WHERE alert.tenant_id=$3
                               AND alert.llm_payload IS NOT NULL
                               AND alert.case_id IS NULL
                               AND alert.canonical_alert_id IS NULL
                               AND alert.funnel_stage IS DISTINCT FROM 'deduplicated'
                               AND COALESCE(alert.disposition, '') NOT IN
                                   ('false_positive','benign','benign_true_positive')
                               AND (
                                    NULLIF(BTRIM(COALESCE(alert.disposition, '')), '') IS NOT NULL
                                    OR alert.created_at <= now() - make_interval(secs => $2)
                               )
                               AND COALESCE(alert.correlation_state, '') NOT IN ('cased','no_case')
                               AND (
                                    alert.correlation_state IS DISTINCT FROM 'deferred'
                                    OR alert.correlation_retry_at IS NULL
                                    OR alert.correlation_retry_at <= now()
                               )
                               AND (
                                    alert.correlation_owner IS NULL
                                    OR (alert.correlation_owner=$4
                                        AND alert.correlation_state='error')
                                    OR (alert.correlation_owner=$4
                                        AND alert.correlation_claimed_at < now() - make_interval(mins => $1))
                               )
                        )
                        SELECT 1 FROM pending_work LIMIT 1
                        """,
                        settings.claim_ttl_minutes,
                        settings.triage_grace_seconds,
                        tenant_id,
                        settings.owner,
                        operation_name="correlation_pending_work_poll",
                    )
                if rows:
                    busy_seconds = max(1.0, float(settings.busy_poll_interval_seconds))
                    return busy_seconds
        except SafeDbUnavailableError as exc:
            logger.warning("worker.poll_failed", error=str(exc))
            return float(settings.poll_interval_seconds)
        return float(settings.poll_interval_seconds)

    async def run_forever(self) -> None:
        await self.mark_lifecycle_start()
        logger.info(
            "worker.started",
            poll_seconds=settings.poll_interval_seconds,
            theta=settings.theta,
        )
        while not self._stop.is_set():
            results: list[dict] = []
            try:
                results = await self.run_cycle()
            except Exception as exc:  # noqa: BLE001
                logger.warning("worker.cycle_failed", error=str(exc))
            
            # Rebuild phases continue one committed batch at a time without the
            # normal 60-second idle delay; there is still only one worker cycle.
            cycle_claimed = any(int(result.get("claimed") or 0) > 0 for result in results)
            poll_seconds = await self.next_poll_seconds(cycle_claimed=cycle_claimed)
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._stop.wait(), timeout=poll_seconds)
        
        await self.mark_lifecycle_stop()
        logger.info("worker.stopped")


async def main() -> None:  # pragma: no cover — container entry point
    pool = await create_pool()
    graph = GraphProjector()
    await graph.connect()
    worker = CorrelationWorker(pool, graph=graph)
    try:
        await worker.mark_lifecycle_start()
        await worker.run_forever()
    finally:
        await graph.close()
        await pool.close()


__all__ = ["CorrelationWorker", "active_tenants", "main"]
