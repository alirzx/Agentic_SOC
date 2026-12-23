"""Bounded, fenced outbox delivery. Run via python -m app.services.tkg.worker."""

import argparse
import asyncio
import hashlib
import json
import logging
import os
import random
import time
from uuid import UUID

import asyncpg
import httpx
from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.services.tkg.binding import Binding, BindingError, tls_context
from app.services.tkg import derived, metrics
from app.services.tkg.shutdown import worker_shutdown, sleep_or_stop
from app.services.tkg.projection import freeze
from app.services.tkg_evaluation.sender import RecordError

logger = logging.getLogger(__name__)

NORMALIZER_RETRY_CODES = {"soc_normalizer_busy", "soc_normalizer_timeout"}
NORMALIZER_SYSTEM_CODES = {
    "process_spawn_failure", "normalizer_import_failure", "normalizer_exit_failure",
    "normalizer_protocol_error", "normalizer_invalid_json",
    "canonical_event_validation_failure",
}
NORMALIZER_DATA_CODES = {"normalizer_output_limit"}
CLAIM = """
SELECT d.id AS delivery, d.alert_row_id, d.snapshot, d.payload, d.attempts, d.normalizer_deferrals, b.*
FROM tkg_alert_deliveries d JOIN workspace_tkg_bindings b
 ON (d.binding_id,d.tenant_id)=(b.id,b.tenant_id)
WHERE b.enabled AND EXISTS(SELECT 1 FROM tenants t WHERE t.id=b.tenant_id AND t.is_active)
 AND (b.connector_id IS NULL OR EXISTS(SELECT 1 FROM connectors c WHERE c.tenant_id=b.tenant_id AND c.id=b.connector_id AND c.is_enabled))
 AND d.state IN ('not_submitted','retry_scheduled','submitting')
 AND (b.normalizer_retry_after IS NULL OR b.normalizer_retry_after <= now())
 AND d.next_attempt <= now()
ORDER BY d.next_attempt,d.id LIMIT 1 FOR UPDATE OF d SKIP LOCKED
"""


class WorkerSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AISOC_TKG_WORKER_", extra="ignore", env_ignore_empty=True)
    derived_enabled: bool = False
    max_attempts: int = Field(6, ge=1, le=12)
    lease_seconds: float = Field(60, ge=30, le=300)
    request_timeout_seconds: float = Field(15, ge=1, le=60)
    db_timeout_seconds: float = Field(10, ge=1, le=30)
    db_command_seconds: float = Field(15, ge=1, le=45)
    idle_seconds: float = Field(5, ge=1, le=60)
    rate: int = Field(1, ge=1, le=5)
    retry_base_seconds: float = Field(3, ge=1, le=30)
    retry_max_seconds: float = Field(300, ge=30, le=3600)
    reconnect_max_seconds: float = Field(30, ge=5, le=120)
    metrics_interval_seconds: float = Field(30, ge=15, le=300)

    @model_validator(mode="after")
    def check_lease(self):
        if self.lease_seconds <= 2 * self.request_timeout_seconds + self.db_command_seconds:
            raise ValueError("worker lease must cover both HTTP requests and lease verification")
        return self


class DeliveryError(Exception):
    def __init__(self, code, transient=False):
        super().__init__(code)
        self.code = code
        self.transient = transient


async def request_json(http, method, url, token, data=None, *, timeout=15, receipt_lookup=False):
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    if receipt_lookup:
        headers["X-Soorin-Receipt-Lookup"] = "1"
    try:
        async with (
            asyncio.timeout(timeout),
            http.stream(
                method, url, content=data, headers=headers
            ) as reply,
        ):
            if reply.status_code not in {200, 409, 503}:
                raise DeliveryError(f"http_{reply.status_code}", reply.status_code in {408, 429, 500, 502, 503, 504})
            buf = bytearray()
            size_limit = 4096 if reply.status_code != 200 else 1048576
            async for part in reply.aiter_bytes():
                buf.extend(part)
                if len(buf) > size_limit:
                    raise DeliveryError("response_too_large" if reply.status_code == 200 else f"http_{reply.status_code}", reply.status_code == 503)
            if reply.status_code != 200:
                try:
                    conflict = json.loads(buf)
                except ValueError:
                    conflict = {}
                if isinstance(conflict, dict):
                    if reply.status_code == 503:
                        marker = conflict.get("code")
                        if marker == "database_pool_timeout":
                            raise DeliveryError(marker, transient=True)
                        if isinstance(marker, str) and marker in NORMALIZER_SYSTEM_CODES | NORMALIZER_DATA_CODES:
                            raise DeliveryError(marker, transient=marker in NORMALIZER_SYSTEM_CODES)
                        raise DeliveryError("http_503", transient=True)
                    # Existing TKG releases expose the stable marker as error.
                    # Keep unknown and authority conflicts terminal.
                    for key in ("code", "error"):
                        marker = conflict.get(key)
                        if isinstance(marker, str) and marker in NORMALIZER_RETRY_CODES:
                            raise DeliveryError(marker, transient=True)
                raise DeliveryError(f"http_{reply.status_code}", reply.status_code == 503)
            result = json.loads(buf)
            if not isinstance(result, dict):
                raise ValueError
            return result
    except (TimeoutError, httpx.TransportError):
        raise DeliveryError("transport_uncertain", True) from None
    except ValueError:
        raise DeliveryError("invalid_response") from None


def receipt_state(status, delivery_state=None):
    if status not in ("pending", "registered", "submitted", "bound", "failed", "quarantined"):
        raise DeliveryError("unknown_receipt_status")
    if delivery_state not in (
        None, "accepted", "queued", "running", "waiting_for_dependency", "bound", "quarantined",
        "failed", "failed_recoverable", "retryable_failure", "terminal_failure",
    ):
        raise DeliveryError("unknown_receipt_delivery_state")
    if status == "bound":
        return "bound"
    if delivery_state in {"failed_recoverable", "retryable_failure"} and status != "quarantined":
        return "pending_materialization"
    if status in {"failed", "quarantined"} or delivery_state in {"failed", "terminal_failure", "quarantined"}:
        return "quarantined"
    if status in {"pending", "registered", "submitted"}:
        return "pending_materialization"
    raise DeliveryError("unknown_receipt_delivery_state")


def validate_preview(preview, binding, source_record, event_type="security_alert"):
    """The source bearer authenticates the route; additional scope fields are optional in v1."""
    event = preview.get("canonical_event")
    expected = {
        "source_record_id": str(source_record),
        "tenant_id": binding.tkg_tenant,
        "source_system": binding.source_system,
        "source_instance": binding.source_instance,
        "event_type": event_type,
    }
    if (
        preview.get("schema_version") != "soorin.ingestion-preview.v1"
        or preview.get("persistent_writes") is not False
        or not isinstance(event, dict)
        or any(event.get(k) != v for k, v in expected.items())
        or preview.get("knowledge_base_id", str(binding.kb_id)) != str(binding.kb_id)
        or preview.get("source_id", str(binding.source_id)) != str(binding.source_id)
    ):
        raise DeliveryError("preview_scope_or_identity_mismatch")


async def deliver(conn, http, settings=None, *, derived_lane=False):
    settings = settings or WorkerSettings()
    table = derived.TABLE if derived_lane else "tkg_alert_deliveries"
    active_binding = "b.enabled AND b.derived_knowledge" if derived_lane else "b.enabled"
    active_binding += """ AND EXISTS(SELECT 1 FROM tenants t WHERE t.id=b.tenant_id AND t.is_active)
      AND (b.connector_id IS NULL OR EXISTS(SELECT 1 FROM connectors c WHERE c.tenant_id=b.tenant_id AND c.id=b.connector_id AND c.is_enabled))"""
    async with conn.transaction():
        row = await conn.fetchrow(derived.CLAIM if derived_lane else CLAIM)
        if row is None:
            return False
        kind = row["record_kind"] if derived_lane else "alert"
        metrics.record_transitions.labels(kind, "submission", "claimed").inc()
        delivery = row["delivery"]
        binding = Binding.from_row(row, row["tenant_id"])
        try:
            record_attempts = max(0, row["attempts"] - row.get("normalizer_deferrals", 0))
            if record_attempts >= settings.max_attempts:
                raise RecordError("attempts_exhausted")
            payload = row["payload"]
            if payload is None:
                payload = derived.freeze(row) if derived_lane else freeze(json.loads(row["snapshot"]), binding)
        except (RecordError, ValueError, TypeError, KeyError) as exc:
            await conn.execute(
                f"UPDATE {table} SET state='quarantined',snapshot=NULL,error_code=$2,updated_at=now() WHERE id=$1",
                delivery,
                getattr(exc, "code", "invalid_snapshot"),
            )
            metrics.deliveries.labels("quarantined").inc()
            metrics.record_transitions.labels(kind, "submission", "quarantined").inc()
            return True
        attempt = row["attempts"] + 1
        await conn.execute(
            f"""UPDATE {table} SET state='submitting',attempts=$2,payload=$3,
            payload_hash=$4,snapshot=NULL,next_attempt=now()+$5::double precision*interval '1 second',updated_at=now()
            WHERE id=$1""",
            delivery,
            attempt,
            payload,
            hashlib.sha256(payload).hexdigest(),
            settings.lease_seconds,
        )

    receipt = status = processing = code = None
    delay = 0
    phase = "preview"
    submission_started = time.monotonic()
    try:
        base = f"{binding.origin()}/api/v1/sources/{binding.source_id}/soc"
        token = binding.credential("ingest")
        preview = await request_json(http, "POST", base + "/preview", token, payload, timeout=settings.request_timeout_seconds)
        if derived_lane:
            profile, event_type, source_record = derived.source_identity(row)
            validate_preview(preview, binding, source_record, event_type)
            if preview["canonical_event"].get("curated_payload_version") != profile:
                raise DeliveryError("derived_profile_mismatch")
        else:
            validate_preview(preview, binding, row["alert_row_id"])
        # Recheck disable and lease ownership after preview. An ingest already
        # in flight can finish after disable; no lock spans network I/O.
        live = await conn.fetchval(
            f"""SELECT EXISTS (
            SELECT 1 FROM {table} d JOIN workspace_tkg_bindings b
            ON (d.binding_id,d.tenant_id)=(b.id,b.tenant_id)
            WHERE d.id=$1 AND d.attempts=$2 AND d.state='submitting'
              AND d.next_attempt > clock_timestamp() AND {active_binding})""",
            delivery,
            attempt,
        )
        if not live:
            metrics.deliveries.labels("fenced").inc()
            metrics.record_transitions.labels(kind, "submission", "fenced").inc()
            return True
        phase = "ingest"
        try:
            result = await request_json(http, "POST", base + "/ingest", token, payload, timeout=settings.request_timeout_seconds)
        except DeliveryError as exc:
            if exc.code in {"invalid_response", "response_too_large"}:
                raise DeliveryError("invalid_receipt", transient=True) from None
            raise
        if result.get("schema_version") != "soorin.ingestion-receipt.v1":
            raise DeliveryError("invalid_receipt", transient=True)
        try:
            receipt = UUID(str(result.get("receipt_id")))
            status = result.get("status")
            processing = result.get("delivery_state")
            state = receipt_state(status, processing)
        except (ValueError, TypeError, DeliveryError):
            receipt = status = processing = None
            raise DeliveryError("invalid_receipt", transient=True) from None
    except (DeliveryError, BindingError, ValueError, TypeError) as exc:
        code = getattr(exc, "code", "invalid_binding_or_receipt")
        if code == "http_422":
            code = f"{phase}_http_422"
        outage = code in NORMALIZER_RETRY_CODES | NORMALIZER_SYSTEM_CODES
        retry = outage or (isinstance(exc, DeliveryError) and exc.transient and record_attempts + 1 < settings.max_attempts)
        state = "retry_scheduled" if retry else "quarantined"
        delay = random.uniform(1, min(settings.retry_max_seconds, settings.retry_base_seconds * 2**(record_attempts + 1))) if retry else 0
    outage = code in NORMALIZER_RETRY_CODES | NORMALIZER_SYSTEM_CODES
    if outage:
        delay = random.uniform(settings.retry_max_seconds / 2, settings.retry_max_seconds)
    async with conn.transaction():
        updated = await conn.execute(
            f"""UPDATE {table} SET state=$2,receipt_id=$3,receipt_status=$4,
            normalizer_deferrals=normalizer_deferrals+$9::integer,error_code=$5,next_attempt=now()+$6::double precision*interval '1 second',updated_at=now(),receipt_delivery_state=$8,
            receipt_accepted_at=CASE WHEN $3::uuid IS NULL THEN receipt_accepted_at ELSE COALESCE(receipt_accepted_at,now()) END
            WHERE id=$1 AND attempts=$7 AND state='submitting'""",
            delivery,
            state,
            receipt,
            status,
            code,
            delay,
            attempt,
            processing,
            int(outage),
        )
        if outage and updated == "UPDATE 1":
            await conn.execute(
                """UPDATE workspace_tkg_bindings SET normalizer_retry_after=GREATEST(normalizer_retry_after,
                   now()+$3::double precision*interval '1 second') WHERE tenant_id=$1 AND id=$2 AND enabled""",
                binding.tenant_id, binding.id, delay,
            )
    logger.info(
        "tkg_delivery id=%s workspace=%s receipt=%s state=%s code=%s attempt=%s elapsed_ms=%s persisted=%s",
        delivery,
        binding.tenant_id,
        receipt,
        state,
        code,
        attempt,
        round((time.monotonic() - submission_started) * 1000),
        updated == "UPDATE 1",
    )
    outcome = state if updated == "UPDATE 1" else "fenced"
    metrics.deliveries.labels(outcome).inc()
    metrics.record_transitions.labels(kind, "submission", outcome).inc()
    metrics.delivery_seconds.observe(time.monotonic() - submission_started)
    return True


async def report_queue(conn):
    stats = await conn.fetchrow(
        """SELECT count(*) total,count(*) FILTER (WHERE next_attempt <= now()) due,
           coalesce(max(extract(epoch from now()-created_at)),0) oldest
           FROM tkg_alert_deliveries WHERE state IN ('not_submitted','retry_scheduled','submitting')"""
    )
    metrics.queue.labels("outbox").set(stats["total"])
    metrics.queue.labels("due").set(stats["due"])
    metrics.oldest.labels("outbox").set(float(stats["oldest"]))
    metrics.export("sync")


async def backfill(conn, args):
    # Each invocation processes one page. The last UUID is its resume cursor.
    async with conn.transaction():
        rows = await conn.fetch(
            """SELECT a.id FROM alerts a WHERE a.tenant_id=$1
            AND ($2::uuid IS NULL OR a.connector_id=$2) AND ($3::uuid IS NULL OR a.id>$3)
            AND ($5='all' OR (a.canonical_alert_id IS NULL
              AND a.funnel_stage IS DISTINCT FROM 'deduplicated'))
            AND EXISTS (SELECT 1 FROM workspace_tkg_bindings b WHERE b.enabled
              AND (b.tenant_id,b.connector_id)=(a.tenant_id,a.connector_id))
            ORDER BY a.id LIMIT $4""",
            args.workspace,
            args.connector,
            args.after,
            args.batch,
            getattr(args, "delivery_scope", "canonical"),
        )
        if args.apply:
            await conn.execute(
                """SELECT tkg_enqueue_scoped(a,b,$3) FROM alerts a JOIN workspace_tkg_bindings b
              ON (a.tenant_id,a.connector_id)=(b.tenant_id,b.connector_id)
              WHERE a.tenant_id=$1 AND a.id=ANY($2::uuid[]) AND b.enabled""",
                args.workspace,
                [r["id"] for r in rows],
                getattr(args, "delivery_scope", "canonical"),
            )
    if rows:
        await asyncio.sleep(len(rows) / args.rate)
    print(json.dumps({"apply": args.apply, "delivery_scope": getattr(args, "delivery_scope", "canonical"),
                      "examined": len(rows), "after": str(rows[-1]["id"]) if rows else None}))


async def refresh_receipts(conn, http, args):
    # Explicit operator diagnostics only. The ordinary worker never needs this grant.
    rows = await conn.fetch(
        """SELECT d.id AS delivery,d.receipt_id,b.* FROM tkg_alert_deliveries d
        JOIN workspace_tkg_bindings b ON (b.id,b.tenant_id)=(d.binding_id,d.tenant_id)
        WHERE d.tenant_id=$1 AND b.enabled AND d.state='pending_materialization'
        ORDER BY d.updated_at LIMIT $2""",
        args.workspace,
        args.batch,
    )
    for row in rows:
        live = await conn.fetchrow(
            "SELECT * FROM workspace_tkg_bindings WHERE id=$1 AND tenant_id=$2 AND enabled", row["id"], args.workspace
        )
        if not live:
            continue
        b = Binding.from_row(live, args.workspace)
        url = f"{b.origin()}/api/v1/kbs/{b.kb_id}/knowledge/receipts/{row['receipt_id']}/status"
        result = await request_json(http, "GET", url, b.credential("diagnostics"))
        if result.get("receipt_id") != str(row["receipt_id"]):
            raise DeliveryError("receipt_identity_mismatch")
        state = receipt_state(result.get("status"), result.get("delivery_state"))
        await conn.execute(
            """UPDATE tkg_alert_deliveries SET state=$2, receipt_status=$3,
            error_code=$4,receipt_delivery_state=$5,updated_at=now() WHERE id=$1 AND state='pending_materialization' AND receipt_id=$6""",
            row["delivery"],
            state,
            result["status"],
            "materialization_failed" if state == "quarantined" else None,
            result.get("delivery_state"),
            row["receipt_id"],
        )
        await asyncio.sleep(1 / args.rate)


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["run", "backfill", "receipts"])
    parser.add_argument("--workspace", type=UUID)
    parser.add_argument("--connector", type=UUID)
    parser.add_argument("--after", type=UUID)
    parser.add_argument("--batch", type=int, choices=range(1, 101), default=10, metavar="1..100")
    parser.add_argument("--rate", type=int, choices=range(1, 6))
    parser.add_argument("--delivery-scope", choices=("canonical", "all"), default="canonical")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if args.mode != "run" and not args.workspace:
        parser.error("--workspace required")
    if args.mode == "run" and os.getenv("AISOC_TKG_AUTO_INGEST_ENABLED", "false").lower() != "true":
        return
    settings = WorkerSettings()
    args.rate = args.rate or settings.rate
    logging.basicConfig(level=logging.INFO)
    dsn = os.environ["DATABASE_URL"].replace("postgresql+asyncpg://", "postgresql://")
    with worker_shutdown() as stop:
        await run_worker(args, settings, dsn, stop)


async def run_worker(args, settings, dsn, stop):
    async with httpx.AsyncClient(trust_env=False, timeout=settings.request_timeout_seconds, verify=tls_context()) as http:
        reconnect_delay = 1.0
        next_metrics = 0.0
        while not stop.is_set():
            conn = None
            try:
                conn = await asyncpg.connect(dsn, timeout=settings.db_timeout_seconds, command_timeout=settings.db_command_seconds)
                if args.mode == "backfill":
                    await backfill(conn, args)
                    return
                if args.mode == "receipts":
                    await refresh_receipts(conn, http, args)
                    return
                prefer_derived = False
                while not stop.is_set():
                    worked = await deliver(conn, http, settings, derived_lane=prefer_derived)
                    if not worked and settings.derived_enabled and not stop.is_set():
                        worked = await deliver(conn, http, settings, derived_lane=not prefer_derived)
                    if settings.derived_enabled:
                        prefer_derived = not prefer_derived
                    if time.monotonic() >= next_metrics:
                        await report_queue(conn)
                        next_metrics = time.monotonic() + settings.metrics_interval_seconds
                    reconnect_delay = 1.0
                    await sleep_or_stop(stop, 1 / args.rate if worked else settings.idle_seconds)
            except (OSError, TimeoutError, asyncpg.PostgresConnectionError) as exc:
                if args.mode != "run":
                    raise
                logger.warning("tkg_worker_database_reconnect type=%s", type(exc).__name__)
            finally:
                if conn is not None:
                    try:
                        await conn.close(timeout=5)
                    except (OSError, TimeoutError, asyncpg.PostgresConnectionError):
                        conn.terminate()
            await sleep_or_stop(stop, random.uniform(reconnect_delay / 2, reconnect_delay))
            reconnect_delay = min(settings.reconnect_max_seconds, reconnect_delay * 2)


if __name__ == "__main__":
    asyncio.run(main())
