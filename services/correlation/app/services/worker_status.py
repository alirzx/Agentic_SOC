"""Durable correlation worker heartbeat and cycle outcome ledger."""

from __future__ import annotations

import json
import uuid

import structlog

from app.safe_db import safe_execute

logger = structlog.get_logger()


def _sanitize_error(value: object, limit: int = 200) -> str:
    cleaned = str(value).replace("\r", " ").replace("\n", " ")
    return " ".join(cleaned.split())[:limit]


class CorrelationWorkerStatusStore:
    """Write instance and tenant correlation status to PostgreSQL."""

    def __init__(self, pool, *, instance_id: str) -> None:
        self._pool = pool
        self._instance_id = instance_id[:128]

    async def _write(self, operation_name: str, sql: str, *args: object) -> bool:
        try:
            return await safe_execute(
                self._pool,
                sql,
                *args,
                operation_name=operation_name,
            )
        except Exception as exc:  # noqa: BLE001 - heartbeat must never crash the cycle loop
            logger.warning(
                "worker_status.write_failed",
                operation=operation_name,
                error_type=type(exc).__name__,
                error=str(exc).replace("\r", " ").replace("\n", " ")[:200],
            )
            return False

    async def mark_started(
        self,
        *,
        owner: str,
        worker_enabled: bool,
        poll_seconds: int,
        lookback_hours: int,
        runtime_config: dict[str, str | int | bool],
    ) -> bool:
        status = "started" if worker_enabled else "disabled"
        return await self._write(
            "worker_status_mark_started",
            """
            INSERT INTO correlation_worker_status
                (instance_id, owner, status, worker_enabled, poll_seconds,
                 lookback_hours, runtime_config, last_seen_at, updated_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, now(), now())
            ON CONFLICT (instance_id)
            DO UPDATE SET owner = EXCLUDED.owner,
                          status = EXCLUDED.status,
                          worker_enabled = EXCLUDED.worker_enabled,
                          poll_seconds = EXCLUDED.poll_seconds,
                          lookback_hours = EXCLUDED.lookback_hours,
                          runtime_config = EXCLUDED.runtime_config,
                          last_seen_at = now(),
                          updated_at = now()
            """,
            self._instance_id,
            owner,
            status,
            worker_enabled,
            poll_seconds,
            lookback_hours,
            json.dumps(runtime_config, sort_keys=True, separators=(",", ":")),
        )

    async def mark_cycle_started(
        self,
        *,
        runtime_config: dict[str, str | int | bool],
    ) -> bool:
        return await self._write(
            "worker_status_mark_cycle_started",
            """
            UPDATE correlation_worker_status
               SET status = 'started',
                   runtime_config = $2::jsonb,
                   last_cycle_started_at = now(),
                   last_seen_at = now(),
                   cycles_total = cycles_total + 1,
                   updated_at = now()
             WHERE instance_id = $1
            """,
            self._instance_id,
            json.dumps(runtime_config, sort_keys=True, separators=(",", ":")),
        )

    async def mark_cycle_heartbeat(self) -> bool:
        """Refresh last_seen during a cycle that is still in progress."""
        return await self._write(
            "worker_status_mark_cycle_heartbeat",
            """
            UPDATE correlation_worker_status
               SET status = 'started',
                   last_seen_at = now(),
                   updated_at = now()
             WHERE instance_id = $1
            """,
            self._instance_id,
        )

    async def mark_cycle_completed(self, *, tenant_failures: int, error: str | None = None) -> bool:
        failures = max(0, int(tenant_failures))
        status = "healthy" if failures == 0 else "degraded"
        sanitized = _sanitize_error(error or "tenant cycle failures") if failures else None
        return await self._write(
            "worker_status_mark_cycle_completed",
            """
            UPDATE correlation_worker_status
               SET status = $2,
                   last_cycle_completed_at = now(),
                   last_success_at = CASE WHEN $3 = 0 THEN now() ELSE last_success_at END,
                   last_error_at = CASE WHEN $3 = 0 THEN NULL ELSE now() END,
                   last_error = CASE WHEN $3 = 0 THEN NULL ELSE $4 END,
                   cycles_failed = cycles_failed + $3,
                   last_seen_at = now(),
                   updated_at = now()
             WHERE instance_id = $1
            """,
            self._instance_id,
            status,
            failures,
            sanitized,
        )

    async def mark_cycle_failed(self, error: object) -> bool:
        sanitized = _sanitize_error(error)
        return await self._write(
            "worker_status_mark_cycle_failed",
            """
            UPDATE correlation_worker_status
               SET status = 'degraded',
                   last_cycle_completed_at = now(),
                   last_error_at = now(),
                   last_error = $2,
                   cycles_failed = cycles_failed + 1,
                   last_seen_at = now(),
                   updated_at = now()
             WHERE instance_id = $1
            """,
            self._instance_id,
            sanitized,
        )

    async def mark_tenant_success(
        self,
        tenant_id: uuid.UUID,
        *,
        alerts_claimed: int,
        cases_created: int,
        cases_reused: int,
    ) -> bool:
        return await self._write(
            "worker_status_mark_tenant_success",
            """
            INSERT INTO correlation_tenant_status
                (tenant_id, instance_id, last_cycle_completed_at, last_success_at,
                 alerts_claimed, cases_created, cases_reused, last_error_at,
                 last_error, updated_at)
            VALUES ($1, $2, now(), now(), $3, $4, $5, NULL, NULL, now())
            ON CONFLICT (tenant_id)
            DO UPDATE SET instance_id = EXCLUDED.instance_id,
                          last_cycle_completed_at = now(),
                          last_success_at = now(),
                          alerts_claimed = EXCLUDED.alerts_claimed,
                          cases_created = EXCLUDED.cases_created,
                          cases_reused = EXCLUDED.cases_reused,
                          last_error_at = NULL,
                          last_error = NULL,
                          updated_at = now()
            """,
            tenant_id,
            self._instance_id,
            max(0, int(alerts_claimed)),
            max(0, int(cases_created)),
            max(0, int(cases_reused)),
        )

    async def mark_tenant_failed(self, tenant_id: uuid.UUID, error: object) -> bool:
        sanitized = _sanitize_error(error)
        return await self._write(
            "worker_status_mark_tenant_failed",
            """
            INSERT INTO correlation_tenant_status
                (tenant_id, instance_id, last_cycle_completed_at, last_error_at,
                 last_error, alerts_claimed, cases_created, cases_reused, updated_at)
            VALUES ($1, $2, now(), now(), $3, 0, 0, 0, now())
            ON CONFLICT (tenant_id)
            DO UPDATE SET instance_id = EXCLUDED.instance_id,
                          last_cycle_completed_at = now(),
                          last_error_at = now(),
                          last_error = EXCLUDED.last_error,
                          updated_at = now()
            """,
            tenant_id,
            self._instance_id,
            sanitized,
        )

    async def mark_stopped(self) -> bool:
        return await self._write(
            "worker_status_mark_stopped",
            """
            UPDATE correlation_worker_status
               SET status = 'stopped',
                   last_seen_at = now(),
                   updated_at = now()
             WHERE instance_id = $1
            """,
            self._instance_id,
        )
