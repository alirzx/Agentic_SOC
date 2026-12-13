"""Persistent agent decision ledger (Phase 1A).

Writes investigation runs, events, and artifacts to the same Postgres tables
created by ``services/api/migrations/008_investigation_ledger.sql``.

The agents service uses raw ``asyncpg`` for these writes — it's the only
service that needs database access and we don't want to drag in the full
SQLAlchemy stack just for three tables. The API service exposes the read
side via SQLAlchemy ORM models in ``services/api/app/models/investigation.py``.

Design notes
------------
* All writes are best-effort. If the database is unreachable we log and
  continue — the agent's primary job is to investigate, not to be a
  bookkeeping service. The realtime stream is unaffected.
* The ``investigation_events`` table is append-only and per-run sequence is
  enforced by a ``UNIQUE(run_id, seq)`` constraint, so the writer must keep a
  monotonic counter per run.
* ``tenant_id`` is required by the RLS policies. The agent currently passes a
  string tenant id (e.g. ``"default"``); we resolve it to the canonical UUID
  by looking it up in the ``tenants`` table on first write per run.
"""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from contextvars import ContextVar
from datetime import datetime
from typing import Any

import asyncpg
import structlog

from app.privacy.tenant import CANONICAL_SEED_TENANT_ID, resolve_canonical_tenant

logger = structlog.get_logger()


class LedgerPersistError(RuntimeError):
    """Raised by the durable write paths (e.g. :func:`persist_auto_triage`) when
    a real database error occurs, so the caller can retry / dead-letter instead
    of silently losing the outcome (issue #571). A *missing* database (no
    ``DATABASE_URL``) is NOT an error — those paths no-op and return ``False``.
    """


_POOL: asyncpg.Pool | None = None
_COORDINATOR_POOL: asyncpg.Pool | None = None
_KAFKA_PRODUCER: Any | None = None


def _normalise_dsn(url: str) -> str:
    """Convert SQLAlchemy-style DSNs to plain Postgres ones for asyncpg."""
    return url.replace("postgresql+asyncpg://", "postgresql://").replace("postgres+asyncpg://", "postgresql://")


async def get_pool() -> asyncpg.Pool | None:
    """Lazy-init a connection pool. Returns None if no DATABASE_URL is set."""
    global _POOL
    if _POOL is not None:
        return _POOL

    dsn = os.environ.get("DATABASE_URL", "").strip()
    if not dsn:
        logger.debug("ledger.disabled", reason="DATABASE_URL not set")
        return None

    try:
        _POOL = await asyncpg.create_pool(
            dsn=_normalise_dsn(dsn),
            min_size=1,
            max_size=4,
            command_timeout=10,
        )
        logger.info("ledger.pool_initialised")
        return _POOL
    except Exception as exc:  # noqa: BLE001
        logger.warning("ledger.pool_init_failed", error=str(exc))
        return None


async def open_coordinator_pool():
    """Called once during startup, before any worker. Never fall back after a connection error."""
    global _COORDINATOR_POOL
    dsn = os.getenv("AISOC_INVESTIGATION_DATABASE_URL", "").strip()
    if not dsn or _COORDINATOR_POOL is not None:
        return await coordinator_pool()
    default = await get_pool()
    if default is None:
        raise ValueError("Missing Agents database")
    pool = await asyncpg.create_pool(dsn=_normalise_dsn(dsn), min_size=1, max_size=4, command_timeout=10)
    try:
        identity = "SELECT current_database(),inet_server_addr(),inet_server_port()"
        if await pool.fetchrow(identity) != await default.fetchrow(identity):
            raise ValueError("Investigation database must match the Agents database")
    except BaseException:
        await pool.close()
        raise
    _COORDINATOR_POOL = pool
    return pool


async def coordinator_pool():
    if _COORDINATOR_POOL is not None:
        return _COORDINATOR_POOL
    if os.getenv("AISOC_INVESTIGATION_DATABASE_URL", "").strip():
        raise LedgerPersistError("Restricted database has not been initialized")
    return await get_pool()


async def close_pool() -> None:
    global _POOL, _COORDINATOR_POOL
    if _COORDINATOR_POOL is not None:
        await _COORDINATOR_POOL.close()
        _COORDINATOR_POOL = None
    if _POOL is not None:
        await _POOL.close()
        _POOL = None


# The canonical seed tenant (migration 001). Its slug/name can be renamed by the
# demo seed (slug 'default' → 'demo'), but this UUID is stable — so the 'default'
# placeholder ref resolves here regardless of the current slug. See issue #601.
_CANONICAL_TENANT_ID = CANONICAL_SEED_TENANT_ID


async def _resolve_tenant_id(conn: asyncpg.Connection, tenant_ref: str) -> uuid.UUID | None:
    """Look up the canonical tenant UUID. Accepts a UUID string, slug, or name.

    The ``"default"`` placeholder — the agents service's fallback when a caller
    doesn't pass an explicit tenant — resolves to the canonical seed tenant, or,
    in a single-tenant install, to the sole tenant. This fixes issue #601: the
    demo seed renames the seed tenant's slug from ``default`` to ``demo``, so
    ``"default"`` matched nothing and every investigation was silently skipped.

    Returns None only when the ref is genuinely ambiguous (an unknown ref, or
    ``"default"`` with several tenants and no canonical one). Callers skip the
    write rather than violate the FK — but should log loudly, not at debug.
    """
    canonical = await resolve_canonical_tenant(tenant_ref, connection=conn)
    return uuid.UUID(canonical) if canonical is not None else None


async def resolve_tenant(tenant_ref: str) -> uuid.UUID | None:
    """Resolve a tenant ref (UUID string / slug / name) to its UUID, or None.

    Best-effort (no DB configured or lookup failure ⇒ None). Used by the shared
    graph runner to attribute per-node ledger events (issue #569)."""
    canonical = await resolve_canonical_tenant(tenant_ref)
    return uuid.UUID(canonical) if canonical is not None else None


async def _set_rls_context(conn: asyncpg.Connection, tenant_id: uuid.UUID) -> None:
    """Match the API service's set_rls_context — required so the audit-log
    immutability trigger and tenant policies allow our INSERTs."""
    from app.coordinator.intents import scope
    await scope(conn, tenant_id)


async def start_run(
    *,
    run_id: uuid.UUID,
    case_id: str,
    tenant_ref: str,
    alert_summary: str,
    raw_alert: dict[str, Any] | None,
    model_used: str | None = None,
) -> uuid.UUID | None:
    """Insert a new ``investigation_runs`` row. Returns the resolved tenant
    UUID on success (caller can cache it for subsequent writes), None on
    failure."""
    pool = await get_pool()
    if pool is None:
        return None

    try:
        async with pool.acquire() as conn, conn.transaction():
            tenant_id = await _resolve_tenant_id(conn, tenant_ref)
            if tenant_id is None:
                # Loud, not debug (issue #601): the Investigation Ledger is a
                # headline capability — a silent skip leaves it off with no
                # operator signal after the run has already spent compute.
                logger.warning(
                    "ledger.skip_run",
                    reason="unknown_tenant",
                    tenant_ref=tenant_ref,
                    run_id=str(run_id),
                    case_id=case_id,
                    hint="pass an explicit tenant_id (UUID/slug); 'default' resolves only when a canonical or single tenant exists",
                )
                return None
            await _set_rls_context(conn, tenant_id)
            await conn.execute(
                """
                INSERT INTO investigation_runs
                  (id, tenant_id, case_id, alert_summary, raw_alert,
                   model_used, status, total_tokens, total_cost_usd, iterations,
                   started_at, created_at)
                VALUES
                  ($1, $2, $3, $4, $5::jsonb, $6, 'running', 0, 0, 0, now(), now())
                ON CONFLICT (id) DO NOTHING
                """,
                run_id,
                tenant_id,
                case_id,
                alert_summary[:8000] if alert_summary else None,
                json.dumps(raw_alert or {}),
                model_used,
            )
            logger.info(
                "ledger.run_started",
                run_id=str(run_id),
                case_id=case_id,
                tenant_id=str(tenant_id),
            )
            return tenant_id
    except Exception as exc:  # noqa: BLE001
        logger.warning("ledger.start_run_failed", run_id=str(run_id), error=str(exc))
        return None


async def record_event(
    *,
    run_id: uuid.UUID,
    tenant_id: uuid.UUID,
    seq: int,
    kind: str,
    agent: str,
    summary: str,
    payload: dict[str, Any] | None = None,
    input_hash: str | None = None,
    output_hash: str | None = None,
    duration_ms: int = 0,
    timestamp: datetime | None = None,
) -> uuid.UUID | None:
    """Append an immutable event row. Returns the new event id, or None."""
    pool = await get_pool()
    if pool is None:
        return None

    event_id = uuid.uuid4()
    ts = timestamp or datetime.utcnow()

    try:
        async with pool.acquire() as conn, conn.transaction():
            await _set_rls_context(conn, tenant_id)
            await conn.execute(
                """
                INSERT INTO investigation_events
                  (id, run_id, tenant_id, seq, ts, kind, agent, summary,
                   payload, input_hash, output_hash, duration_ms, created_at)
                VALUES
                  ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10, $11, $12, now())
                ON CONFLICT (run_id, seq) DO NOTHING
                """,
                event_id,
                run_id,
                tenant_id,
                seq,
                ts,
                kind,
                agent,
                summary[:8000],
                json.dumps(payload or {}),
                input_hash,
                output_hash,
                duration_ms,
            )
            return event_id
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "ledger.record_event_failed",
            run_id=str(run_id),
            seq=seq,
            kind=kind,
            error=str(exc),
        )
        return None


async def find_event_id_by_seq(
    *,
    run_id: uuid.UUID,
    tenant_id: uuid.UUID,
    seq: int,
) -> uuid.UUID | None:
    """Return the event UUID for ``(run_id, seq)`` if present."""
    pool = await get_pool()
    if pool is None:
        return None
    try:
        async with pool.acquire() as conn, conn.transaction():
            await _set_rls_context(conn, tenant_id)
            row = await conn.fetchrow(
                """
                SELECT id FROM investigation_events
                 WHERE run_id = $1 AND seq = $2
                 LIMIT 1
                """,
                run_id,
                seq,
            )
            return row["id"] if row else None
    except Exception as exc:  # noqa: BLE001
        logger.debug(
            "ledger.find_event_id_failed",
            run_id=str(run_id),
            seq=seq,
            error=str(exc),
        )
        return None


async def record_artifact(
    *,
    run_id: uuid.UUID,
    tenant_id: uuid.UUID,
    kind: str,
    content: str,
    event_id: uuid.UUID | None = None,
) -> uuid.UUID | None:
    """Persist a large blob (LLM transcript, full report) inline.

    For now we store inline ``TEXT`` rather than offloading to S3 — the
    schema reserves ``blob_ref`` for later. SHA-256 of the content is
    always recorded so callers can verify integrity.
    """
    pool = await get_pool()
    if pool is None:
        return None

    artifact_id = uuid.uuid4()
    sha = hashlib.sha256(content.encode("utf-8")).hexdigest()
    size = len(content.encode("utf-8"))

    try:
        async with pool.acquire() as conn, conn.transaction():
            await _set_rls_context(conn, tenant_id)
            await conn.execute(
                """
                INSERT INTO investigation_artifacts
                  (id, run_id, event_id, tenant_id, kind, content,
                   sha256, size_bytes, created_at)
                VALUES
                  ($1, $2, $3, $4, $5, $6, $7, $8, now())
                """,
                artifact_id,
                run_id,
                event_id,
                tenant_id,
                kind,
                content,
                sha,
                size,
            )
            return artifact_id
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "ledger.record_artifact_failed",
            run_id=str(run_id),
            kind=kind,
            error=str(exc),
        )
        return None


async def complete_run(
    *,
    run_id: uuid.UUID,
    tenant_id: uuid.UUID,
    status: str,
    error: str | None = None,
    iterations: int = 0,
    total_tokens: int | None = None,
    total_cost_usd: float | None = None,
    model_used: str | None = None,
) -> None:
    """Transition a running row to a terminal state once."""
    pool = await get_pool()
    if pool is None:
        return

    try:
        async with pool.acquire() as conn, conn.transaction():
            await _set_rls_context(conn, tenant_id)
            outcome = await conn.execute(
                """
                UPDATE investigation_runs
                   SET status = $2,
                       error = $3,
                       iterations = $4,
                       total_tokens = COALESCE($5::integer, total_tokens),
                       total_cost_usd = COALESCE($6::numeric, total_cost_usd),
                       model_used = COALESCE($7, model_used),
                       completed_at = now()
                 WHERE id = $1 AND tenant_id = $8 AND status = 'running'
                """,
                run_id,
                status,
                error,
                iterations,
                total_tokens,
                total_cost_usd,
                model_used,
                tenant_id,
            )
            if outcome != "UPDATE 1":
                return
            logger.info(
                "ledger.run_completed",
                run_id=str(run_id),
                status=status,
                iterations=iterations,
            )
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "ledger.complete_run_failed",
            run_id=str(run_id),
            error_type=type(exc).__name__,
        )


async def fetch_run(run_id: uuid.UUID, tenant=None) -> dict[str, Any] | None:
    """Load one ``investigation_runs`` row (+ latest report_md artifact).

    Used by poll endpoints when the Redis/in-memory run store misses after an
    agents restart. Best-effort — returns None when the DB is unavailable.
    """
    pool = await get_pool()
    if pool is None:
        return None
    try:
        async with pool.acquire() as conn, conn.transaction():
            if tenant:
                await _set_rls_context(conn, uuid.UUID(str(tenant)))
            row = await conn.fetchrow(
                """
                SELECT id, tenant_id, case_id, alert_summary, model_used,
                       COALESCE(raw_alert->>'id', raw_alert->>'alert_id') AS source_alert_id,
                       status, error, started_at, completed_at
                  FROM investigation_runs
                 WHERE id = $1
                """,
                run_id,
            )
            if row is None:
                return None
            data = dict(row)
            report = await conn.fetchval(
                """
                SELECT content
                  FROM investigation_artifacts
                 WHERE run_id = $1 AND kind = 'report_md'
                 ORDER BY created_at DESC
                 LIMIT 1
                """,
                run_id,
            )
            if isinstance(report, str) and report.strip():
                data["report_md"] = report
            report_fa = await conn.fetchval(
                """
                SELECT content
                  FROM investigation_artifacts
                 WHERE run_id = $1 AND kind = 'report_md_fa'
                 ORDER BY created_at DESC
                 LIMIT 1
                """,
                run_id,
            )
            if isinstance(report_fa, str) and report_fa.strip():
                data["report_md_fa"] = report_fa
            return data
    except Exception as exc:  # noqa: BLE001
        logger.warning("ledger.fetch_run_failed", run_id=str(run_id), error=str(exc))
        return None


def _coerce_uuid(value: Any) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError):
        return None


# Task-local fencing token. Never trust a token from the Kafka payload.
triage_owner: ContextVar[uuid.UUID | None] = ContextVar("triage_owner", default=None)


async def claim_triage(conn, tenant_id, alert_id, owner):
    claimed = await conn.fetchval(
        """UPDATE alerts SET triage_lease_owner=$3,
                  triage_lease_until=clock_timestamp()+interval '5 minutes',
                  triage_ambiguous_reclaims=triage_ambiguous_reclaims+
                      CASE WHEN triage_lease_owner IS NULL THEN 0 ELSE 1 END
           WHERE tenant_id=$1 AND id=$2 AND canonical_content_version='splunk-content-v1'
             AND (triage_lease_until IS NULL OR triage_lease_until<=clock_timestamp())
           RETURNING id""", tenant_id, alert_id, owner,
    )
    if not claimed:
        raise LedgerPersistError("canonical_triage_busy")


async def finish_triage_claim(conn, tenant_id, alert_id, owner):
    # This update holds the row until the verdict transaction commits.
    finished = await conn.fetchval(
        """UPDATE alerts SET triage_lease_owner=NULL,triage_lease_until=NULL
           WHERE tenant_id=$1 AND id=$2 AND triage_lease_owner=$3
             AND triage_lease_until>clock_timestamp() RETURNING id""",
        tenant_id, alert_id, owner,
    )
    if not finished:
        raise LedgerPersistError("canonical_triage_ownership_lost")


async def lock_canonical_triage(conn, tenant_id: uuid.UUID, alert_id: uuid.UUID, run_id: uuid.UUID) -> bool:
    """Verify ownership and check the verdict under the same run-local lock."""
    await _set_rls_context(conn, tenant_id)
    if not await conn.fetchval(
        """SELECT EXISTS(SELECT 1 FROM alerts WHERE id=$1 AND tenant_id=$2
           AND canonical_content_version='splunk-content-v1')""", alert_id, tenant_id,
    ):
        raise LedgerPersistError("canonical_alert_unavailable")
    await conn.execute("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", f"triage:{tenant_id}:{run_id}")
    return await conn.fetchval(
        """SELECT EXISTS(SELECT 1 FROM investigation_runs r JOIN investigation_events e
           ON (e.run_id,e.tenant_id)=(r.id,r.tenant_id)
           WHERE r.id=$1 AND r.tenant_id=$2 AND r.status='completed' AND e.kind='triage_verdict')""",
        run_id, tenant_id,
    )


async def persist_auto_triage(
    *,
    run_id: uuid.UUID,
    alert_id: str | None,
    tenant_ref: str,
    alert_summary: str,
    raw_alert: dict[str, Any] | None,
    tier: str,
    coordinate: bool = False,
    verdict: str,
    confidence: float,
    rationale: str,
    findings: list[str] | None = None,
    proposed_actions: list[dict[str, Any]] | None = None,
    auto_closed: bool = False,
    iterations: int = 0,
    tokens: int = 0,
    cost_usd: float = 0.0,
    model_version: str | None = None,
) -> bool:
    """Durably record an auto-triage outcome (issue #571) in ONE transaction:

    * upsert the ``investigation_runs`` row (idempotent on ``id``),
    * append the verdict as an immutable ``investigation_events`` row (seq 1),
    * mark the run completed, and
    * write the disposition/verdict + rationale + recommendations back onto the
      ``alerts`` row so the alert API surfaces the automated verdict.

    Idempotent: a replay reuses the deterministic ``run_id`` (ON CONFLICT DO
    NOTHING on the run + the ``(run_id, seq)`` event key), so it never
    duplicates ledger rows or outcomes.

    Returns ``True`` when written, ``False`` when skipped (no database
    configured, or an unknown tenant — neither is retryable). Raises
    :class:`LedgerPersistError` on a real DB error so the caller can retry /
    dead-letter. A completed run therefore always carries a non-null verdict.
    """
    pool = await coordinator_pool() if coordinate else await get_pool()
    if pool is None:
        return False

    verdict = (verdict or "").strip() or "needs_review"
    from app.agents.dispositions import normalize_disposition

    canonical_verdict = normalize_disposition(verdict, default="")
    recommendations = proposed_actions or []
    alert_uuid = _coerce_uuid(alert_id)

    try:
        async with pool.acquire() as conn:
            tenant_id = await _resolve_tenant_id(conn, tenant_ref)
            if tenant_id is None:
                logger.debug("ledger.auto_triage_skip", reason="unknown_tenant", tenant_ref=tenant_ref)
                return False
            async with conn.transaction():
                if coordinate:
                    from app.coordinator.intents import scope
                    await scope(conn, tenant_id)
                else:
                    await _set_rls_context(conn, tenant_id)
                owner = triage_owner.get()
                if owner is not None:
                    # Use the same lock order as replay so verdict lookup
                    # cannot race lease release and reacquisition.
                    if await lock_canonical_triage(conn, tenant_id, alert_uuid, run_id):
                        raise LedgerPersistError("canonical_triage_already_completed")
                    await finish_triage_claim(conn, tenant_id, alert_uuid, owner)
                await conn.execute(
                    """
                    INSERT INTO investigation_runs
                      (id, tenant_id, case_id, alert_summary, raw_alert,
                       model_used, status, total_tokens, total_cost_usd, iterations,
                       started_at, created_at)
                    VALUES
                      ($1, $2, $3, $4, $5::jsonb, $6, 'running', 0, 0, 0, now(), now())
                    ON CONFLICT (id) DO NOTHING
                    """,
                    run_id,
                    tenant_id,
                    str(alert_id or ""),
                    (alert_summary or "")[:8000] or None,
                    json.dumps(raw_alert or {}),
                    f"kafka:auto_triage:{tier}",
                )
                event_insert = await conn.execute(
                    """
                    INSERT INTO investigation_events
                      (id, run_id, tenant_id, seq, ts, kind, agent, summary,
                       payload, duration_ms, created_at)
                    VALUES
                      ($1, $2, $3, 1, now(), 'triage_verdict', $4, $5, $6::jsonb, 0, now())
                    ON CONFLICT (run_id, seq) DO NOTHING
                    """,
                    uuid.uuid4(),
                    run_id,
                    tenant_id,
                    f"auto_triage:{tier}",
                    f"verdict={verdict} confidence={confidence:.2f}"[:8000],
                    json.dumps(
                        {
                            "verdict": verdict,
                            "canonical_verdict": canonical_verdict or None,
                            "confidence": confidence,
                            "decision_source": tier,
                            "model_version": model_version,
                            "rationale": rationale,
                            "findings": findings or [],
                            "proposed_actions": recommendations,
                            "auto_closed": auto_closed,
                        }
                    ),
                )
                # A replay retains the original authoritative event, summary and
                # outbox revision. It does not reapply a newly generated verdict.
                if event_insert == "INSERT 0 0":
                    return True
                await conn.execute(
                    """
                    UPDATE investigation_runs
                       SET status = 'completed', iterations = $2,
                           total_tokens = $3, total_cost_usd = $4, completed_at = now()
                     WHERE id = $1 AND tenant_id = $5
                    """,
                    run_id,
                    iterations,
                    tokens,
                    cost_usd,
                    tenant_id,
                )
                if alert_uuid is not None:
                    # Surface the automated verdict on the alert row. Status is
                    # only advanced to 'resolved' when auto-triage auto-closed a
                    # benign/FP alert at high confidence; otherwise the alert
                    # stays open for escalation / human review.
                    # Funnel stage: suppressed on auto-close, else triaged.
                    from app.funnel.stages import stage_after_triage

                    funnel_stage = stage_after_triage(
                        disposition=verdict, auto_closed=bool(auto_closed)
                    )
                    await conn.execute(
                        """
                        UPDATE alerts
                           SET disposition = $3,
                               ai_score = $4,
                               ai_summary = $5,
                               ai_recommendations = $6::jsonb,
                               status = CASE WHEN $7 THEN 'resolved' ELSE status END,
                               resolved_at = CASE WHEN $7 THEN now() ELSE resolved_at END,
                               funnel_stage = CASE
                                   WHEN funnel_stage IN ('cased', 'ready_for_jira', 'jira_pushed', 'investigating')
                                        AND NOT $7
                                   THEN funnel_stage
                                   ELSE $8
                               END,
                               updated_at = now()
                         WHERE id = $1 AND tenant_id = $2
                        """,
                        alert_uuid,
                        tenant_id,
                        verdict[:50],
                        float(confidence),
                        (rationale or "")[:8000] or None,
                        json.dumps(recommendations),
                        auto_closed,
                        funnel_stage,
                    )
                if coordinate and alert_uuid is not None:
                    from app.coordinator.intents import Policy, from_verdict

                    await from_verdict(conn, tenant_id, run_id, alert_uuid, Policy())
        logger.info(
            "ledger.auto_triage_persisted",
            run_id=str(run_id),
            verdict=verdict,
            auto_closed=auto_closed,
            alert_id=str(alert_id or ""),
        )
        return True
    except Exception as exc:  # noqa: BLE001 — re-raised as a typed, retryable error
        logger.warning("ledger.auto_triage_persist_failed", run_id=str(run_id), error=str(exc))
        raise LedgerPersistError(str(exc)) from exc


async def record_suppression(
    *,
    tenant_ref: str,
    signature: str,
    alert_id: Any,
    disposition: str,
    prior_author: str,
) -> bool:
    """Durably record that a repeat alert was auto-suppressed from prior outcome
    memory (Wave 1), so the compounding-reduction metric is measured, not
    estimated. Best-effort: no DB / unknown tenant => no-op (returns False)."""
    pool = await get_pool()
    if pool is None:
        return False
    try:
        async with pool.acquire() as conn, conn.transaction():
            tenant_id = await _resolve_tenant_id(conn, tenant_ref)
            if tenant_id is None:
                return False
            await _set_rls_context(conn, tenant_id)
            await conn.execute(
                """
                INSERT INTO aisoc_outcome_suppressions
                    (id, tenant_id, signature, alert_id, disposition, prior_author, created_at)
                VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, now())
                """,
                tenant_id,
                signature,
                _coerce_uuid(alert_id),
                disposition,
                prior_author,
            )
        return True
    except Exception as exc:  # noqa: BLE001 — metric write is best-effort
        logger.debug("ledger.record_suppression_failed", signature=signature, error=str(exc))
        return False


async def create_task_for_needs_review(
    *,
    alert_id: str | None,
    tenant_ref: str,
    confidence: float,
    rationale: str,
    signature: str | None = None,
) -> bool:
    """Create a manual_review runbook task when LLM confidence is below threshold.

    Called from persist_auto_triage when verdict == 'needs_review'.
    Best-effort: no DB / unknown tenant / SQL error => returns False, never raises.

    ``signature`` is the evidence fingerprint the verdict was computed for. The
    task carries it so analyst feedback can update the *same* outcome prior
    instead of requiring the analysts to re-derive a fingerprint.
    """
    pool = await get_pool()
    if pool is None:
        return False

    alert_uuid = _coerce_uuid(alert_id)
    if alert_uuid is None:
        return False

    try:
        async with pool.acquire() as conn, conn.transaction():
            tenant_id = await _resolve_tenant_id(conn, tenant_ref)
            if tenant_id is None:
                return False

            await _set_rls_context(conn, tenant_id)
            task_id = await conn.fetchval(
                """
                INSERT INTO runbook_tasks
                  (id, tenant_id, alert_id, task_type, title, description, status,
                   created_by, created_at, signature)
                VALUES
                  (gen_random_uuid(), $1, $2, 'manual_review',
                   'Verify Alert Triage (Low AI Confidence)',
                   $3,
                   'pending', 'system', now(), $4)
                RETURNING id
                """,
                tenant_id,
                alert_uuid,
                f"AI confidence ({confidence:.1%}) below threshold. Reasoning: {rationale[:500]}",
                (signature or None),
            )
        logger.info(
            "ledger.task_created_needs_review",
            alert_id=str(alert_id),
            confidence=confidence,
            has_signature=bool(signature),
        )
        # Publish Kafka event for realtime WebSocket fan-out. Best-effort:
        # don't retry or raise if Kafka is down.
        await _publish_runbook_task_event(
            task_id=str(task_id),
            tenant_id=tenant_id,
            alert_id=alert_uuid,
            task_type="manual_review",
            title="Verify Alert Triage (Low AI Confidence)",
            status="pending",
            confidence=confidence,
        )
        return True
    except Exception as exc:  # noqa: BLE001 — task creation is best-effort
        logger.warning(
            "ledger.task_creation_failed",
            alert_id=str(alert_id),
            task_type="manual_review",
            error=str(exc),
        )
        return False


async def _ensure_kafka_producer() -> Any | None:
    """Lazily initialize Kafka producer for runbook task events.

    Returns None if Kafka is not configured (KAFKA_BOOTSTRAP_SERVERS env var missing)
    or if producer initialization fails. Best-effort: no-op if producer unavailable.
    """
    global _KAFKA_PRODUCER
    if _KAFKA_PRODUCER is not None:
        return _KAFKA_PRODUCER

    bootstrap_servers = os.environ.get("KAFKA_BOOTSTRAP_SERVERS", "").strip()
    if not bootstrap_servers:
        return None

    try:
        from aiokafka import AIOKafkaProducer  # noqa: PLC0415 — optional dep, runtime only

        _KAFKA_PRODUCER = AIOKafkaProducer(
            bootstrap_servers=bootstrap_servers,
            value_serializer=lambda v: json.dumps(v).encode("utf-8"),
        )
        await _KAFKA_PRODUCER.start()
        logger.info("ledger.kafka_producer_started", bootstrap=bootstrap_servers)
        return _KAFKA_PRODUCER
    except Exception as exc:  # noqa: BLE001 — producer init is best-effort
        logger.warning("ledger.kafka_producer_init_failed", error=str(exc))
        _KAFKA_PRODUCER = None
        return None


async def _publish_runbook_task_event(
    *,
    task_id: str,
    tenant_id: uuid.UUID,
    alert_id: uuid.UUID,
    task_type: str,
    title: str,
    status: str,
    confidence: float,
) -> None:
    """Publish runbook task creation event to Kafka for realtime WebSocket fan-out.

    Best-effort: no-op if Kafka is unavailable.
    """
    producer = await _ensure_kafka_producer()
    if producer is None:
        return

    try:
        event = {
            "type": "runbook.task_created",
            "task_id": task_id,
            "tenant_id": str(tenant_id),
            "alert_id": str(alert_id),
            "task_type": task_type,
            "title": title,
            "status": status,
            "confidence": confidence,
            "timestamp": datetime.now(tz=None).isoformat(),
        }
        topic = os.environ.get("KAFKA_TOPIC_RUNBOOK", "aisoc.runbook.task_updates")
        await producer.send(topic, value=event)
        logger.debug("ledger.runbook_task_event_published", task_id=task_id, tenant_id=str(tenant_id))
    except Exception as exc:  # noqa: BLE001 — Kafka publish is best-effort
        logger.warning(
            "ledger.runbook_task_event_publish_failed",
            task_id=task_id,
            error=str(exc),
        )
