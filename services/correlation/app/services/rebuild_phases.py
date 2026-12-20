"""Correlation-service-owned tenant rebuild phase machine."""

from __future__ import annotations

import gzip
import hashlib
import json
import time

import structlog
from dataclasses import dataclass
from typing import Any
from uuid import UUID

import asyncpg

from app.core.config import settings

logger = structlog.get_logger()


REBUILD_PHASES = (
    "pausing",
    "archiving",
    "detaching",
    "deleting",
    "seeding",
    "building",
    "finalizing",
    "done",
)

_PHASE_BOUNDS = {
    "pausing": (0, 5),
    "archiving": (5, 15),
    "detaching": (15, 25),
    "deleting": (25, 30),
    "seeding": (30, 40),
    "building": (40, 95),
    "finalizing": (95, 100),
}


@dataclass(frozen=True)
class RebuildPhaseCycle:
    handled: bool
    phase: str | None = None
    job_id: UUID | None = None
    progress_percent: int = 0
    phase_processed: int = 0
    phase_total: int = 0


def _as_uuid(value: Any) -> UUID:
    return value if isinstance(value, UUID) else UUID(str(value))


def _progress(phase: str, processed: int, total: int) -> int:
    start, end = _PHASE_BOUNDS[phase]
    if total <= 0:
        return end
    ratio = min(1.0, max(0.0, processed / total))
    return int(start + ((end - start) * ratio))


async def _advance_job(
    conn: asyncpg.Connection,
    *,
    job_id: UUID,
    tenant_id: UUID,
    phase: str,
    processed: int,
    total: int,
    state: str = "running",
) -> None:
    await conn.execute(
        """
        UPDATE correlation_rebuild_jobs
           SET state=$3, phase=$4,
               phase_processed=$5, phase_total=$6,
               progress_percent=$7, updated_at=now()
         WHERE id=$1 AND tenant_id=$2
        """,
        job_id,
        tenant_id,
        state,
        phase,
        processed,
        total,
        _progress(phase, processed, total),
    )


async def _archive_phase(conn: asyncpg.Connection, job: asyncpg.Record) -> None:
    job_id = job["id"]
    tenant_id = job["tenant_id"]
    case_rows = await conn.fetch(
        """
        SELECT c.id, row_to_json(c)::text AS payload
          FROM aisoc_cases c
         WHERE c.tenant_id=$1
           AND NOT EXISTS (
               SELECT 1 FROM correlation_rebuild_archives a
                WHERE a.job_id=$2 AND a.tenant_id=$1
                  AND a.resource_type='aisoc_case'
                  AND a.resource_id=c.id::text
           )
         ORDER BY c.created_at, c.id
         LIMIT 100
        """,
        tenant_id,
        job_id,
    )
    for row in case_rows:
        payload = gzip.compress(row["payload"].encode("utf-8"))
        await conn.execute(
            """
            INSERT INTO correlation_rebuild_archives (
                job_id, tenant_id, resource_type, resource_id,
                payload, payload_sha256, encoding, expires_at
            ) VALUES ($1,$2,'aisoc_case',$3,$4,$5,'json.gz',now()+interval '90 days')
            ON CONFLICT (job_id, resource_type, resource_id) DO NOTHING
            """,
            job_id,
            tenant_id,
            str(row["id"]),
            payload,
            hashlib.sha256(payload).hexdigest(),
        )

    # Snapshot all correlation evidence, including losers, independent of dedup timing.
    alert_rows = await conn.fetch(
        """
        SELECT a.id, row_to_json(a)::text AS payload
          FROM alerts a
         WHERE a.tenant_id=$1
           AND a.llm_payload IS NOT NULL
           AND NOT EXISTS (
               SELECT 1 FROM correlation_rebuild_alert_snapshots s
                WHERE s.job_id=$2 AND s.tenant_id=$1 AND s.alert_id=a.id
           )
         ORDER BY a.event_time DESC NULLS LAST, a.id
         LIMIT 500
        """,
        tenant_id,
        job_id,
    )
    for row in alert_rows:
        payload = gzip.compress(row["payload"].encode("utf-8"))
        await conn.execute(
            """
            INSERT INTO correlation_rebuild_alert_snapshots (
                job_id, tenant_id, alert_id, pre_reset_state,
                payload_sha256, expires_at
            ) VALUES ($1,$2,$3,$4,$5,now()+interval '90 days')
            ON CONFLICT (job_id, alert_id) DO NOTHING
            """,
            job_id,
            tenant_id,
            row["id"],
            payload,
            hashlib.sha256(payload).hexdigest(),
        )

    remaining = await conn.fetchrow(
        """
        SELECT
          (SELECT count(*) FROM correlation_rebuild_archives
            WHERE job_id=$1 AND tenant_id=$2 AND resource_type='aisoc_case') AS archived_cases,
          (SELECT count(*) FROM aisoc_cases WHERE tenant_id=$2) AS case_total,
          (SELECT count(*) FROM correlation_rebuild_alert_snapshots
            WHERE job_id=$1 AND tenant_id=$2) AS snapshotted_alerts,
          (SELECT count(*) FROM alerts
                        WHERE tenant_id=$2
              AND llm_payload IS NOT NULL) AS alert_total
        """,
        job_id,
        tenant_id,
    )
    total = int(remaining["case_total"] + remaining["alert_total"])
    processed = int(remaining["archived_cases"] + remaining["snapshotted_alerts"])
    if processed >= total:
        await _advance_job(
            conn,
            job_id=job_id,
            tenant_id=tenant_id,
            phase="archiving",
            processed=total,
            total=total,
        )
        await conn.execute(
            """
            UPDATE correlation_rebuild_jobs
               SET phase='detaching', phase_processed=0, phase_total=0,
                   archived_case_count=$3, progress_percent=15, updated_at=now()
             WHERE id=$1 AND tenant_id=$2
            """,
            job_id,
            tenant_id,
            remaining["archived_cases"],
        )
    else:
        await _advance_job(
            conn,
            job_id=job_id,
            tenant_id=tenant_id,
            phase="archiving",
            processed=processed,
            total=total,
        )


async def _detaching_phase(conn: asyncpg.Connection, job: asyncpg.Record) -> None:
    job_id = job["id"]
    tenant_id = job["tenant_id"]
    scope = job["scope"]
    scope_filter = ""
    if scope == "engine_untouched_only":
        scope_filter = """
          AND NOT EXISTS (
              SELECT 1 FROM aisoc_cases c
               WHERE c.tenant_id=$1 AND c.id=a.case_id
                 AND (
                     c.created_by IS DISTINCT FROM 'correlation-engine'
                     OR c.status IS DISTINCT FROM 'new'
                     OR c.merge_state IS DISTINCT FROM 'active'
                     OR EXISTS (
                         SELECT 1 FROM case_merges m
                          WHERE m.tenant_id=c.tenant_id
                            AND (m.target_case_id=c.id OR m.source_case_id=c.id)
                     )
                     OR EXISTS (
                         SELECT 1 FROM case_splits s
                          WHERE s.tenant_id=c.tenant_id
                            AND (s.parent_case_id=c.id OR s.child_case_id=c.id)
                     )
                     OR EXISTS (
                         SELECT 1 FROM aisoc_cases src
                          WHERE src.tenant_id=c.tenant_id AND src.merged_into_case_id=c.id
                     )
                     OR EXISTS (
                         SELECT 1 FROM aisoc_cases child
                          WHERE child.tenant_id=c.tenant_id AND child.split_from_case_id=c.id
                     )
                 )
          )
        """
    rows = await conn.fetch(
        f"""
        WITH batch AS (
            SELECT a.id
              FROM alerts a
             WHERE a.tenant_id=$1
               AND a.correlation_state IS DISTINCT FROM 'suppressed'
               AND COALESCE(a.disposition,'') NOT IN ('false_positive','benign','benign_true_positive')
               AND a.llm_payload IS NOT NULL
               AND (
                    a.case_id IS NOT NULL
                    OR a.attached_via IS NOT NULL
                    OR a.correlation_owner IS NOT NULL
                    OR a.correlation_claimed_at IS NOT NULL
                    OR a.correlation_state IS NOT NULL
                    OR a.correlation_decision_reason IS NOT NULL
                    OR a.correlation_retry_at IS NOT NULL
                    OR a.correlation_retry_count<>0
                    OR a.correlation_evidence_fingerprint IS NOT NULL
                    OR a.correlation_evidence_version IS NOT NULL
                    OR a.correlation_no_case_at IS NOT NULL
                    OR a.funnel_stage IN ('cased','ready_for_jira','jira_pushed')
               )
               {scope_filter}
             ORDER BY a.event_time DESC NULLS LAST, a.id
             LIMIT 500
             FOR UPDATE OF a SKIP LOCKED
        )
        UPDATE alerts a
           SET case_id=NULL,
               attached_via=NULL,
               funnel_stage=CASE
                   WHEN a.funnel_stage IN ('cased','ready_for_jira','jira_pushed') THEN 'triaged'
                   ELSE a.funnel_stage
               END,
               correlation_owner=NULL,
               correlation_claimed_at=NULL,
               correlation_state=NULL,
               correlation_decision_reason=NULL,
               correlation_retry_at=NULL,
               correlation_retry_count=0,
               correlation_evidence_fingerprint=NULL,
               correlation_evidence_version=NULL,
               correlation_no_case_at=NULL,
               updated_at=now()
          FROM batch
         WHERE a.id=batch.id AND a.tenant_id=$1
        RETURNING a.id
        """,
        tenant_id,
    )
    detached = int(job["detached_alert_count"] or 0) + len(rows)
    await conn.execute(
        """
        UPDATE correlation_rebuild_jobs
           SET detached_alert_count=$3,
               current_batch=current_batch+1,
               phase_processed=$3,
               progress_percent=$4,
               updated_at=now()
         WHERE id=$1 AND tenant_id=$2
        """,
        job_id,
        tenant_id,
        detached,
        _progress("detaching", detached, max(detached, int(job["eligible_alert_count"] or 0))),
    )
    if not rows:
        await conn.execute(
            """
            UPDATE correlation_rebuild_jobs
               SET phase='deleting', phase_processed=0,
                   phase_total=2, progress_percent=25, updated_at=now()
             WHERE id=$1 AND tenant_id=$2
            """,
            job_id,
            tenant_id,
        )


async def _deleting_phase(conn: asyncpg.Connection, job: asyncpg.Record) -> None:
    job_id = job["id"]
    tenant_id = job["tenant_id"]
    # Detaching can clear case_id on case-member dedupe witnesses
    # (funnel_stage='deduplicated' with case_id kept). Their stage is unchanged,
    # so the membership guard (migration 134) allows it behind
    # aisoc.allow_case_unlink=on; only a NEW transition into deduplicated needs
    # aisoc.allow_case_dedupe=on.
    if job["scope"] == "engine_untouched_only":
        rows = await conn.fetch(
            """
            SELECT c.id
              FROM aisoc_cases c
             WHERE c.tenant_id=$1
               AND c.created_by='correlation-engine'
               AND c.status='new'
               AND c.merge_state='active'
               AND NOT EXISTS (
                   SELECT 1 FROM case_merges m
                    WHERE m.tenant_id=c.tenant_id
                      AND (m.target_case_id=c.id OR m.source_case_id=c.id)
               )
               AND NOT EXISTS (
                   SELECT 1 FROM case_splits s
                    WHERE s.tenant_id=c.tenant_id
                      AND (s.parent_case_id=c.id OR s.child_case_id=c.id)
               )
               AND NOT EXISTS (
                   SELECT 1 FROM aisoc_cases src
                    WHERE src.tenant_id=c.tenant_id AND src.merged_into_case_id=c.id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM aisoc_cases child
                    WHERE child.tenant_id=c.tenant_id AND child.split_from_case_id=c.id
               )
            """,
            tenant_id,
        )
        deletable_case_ids = [row["id"] for row in rows]
        deleted = 0
        if deletable_case_ids:
            await conn.execute(
                """
                UPDATE alerts a
                   SET case_id=NULL,
                       attached_via=NULL,
                       funnel_stage=CASE
                           WHEN a.funnel_stage IN ('cased','ready_for_jira','jira_pushed') THEN 'triaged'
                           ELSE a.funnel_stage
                       END,
                       correlation_state=CASE
                           WHEN a.correlation_state='cased' THEN NULL
                           ELSE a.correlation_state
                       END,
                       updated_at=now()
                 WHERE a.tenant_id=$1 AND a.case_id=ANY($2::uuid[])
                """,
                tenant_id,
                deletable_case_ids,
            )
            deleted = await conn.fetchval(
                """
                WITH deleted_cases AS (
                    DELETE FROM aisoc_cases
                     WHERE tenant_id=$1 AND id=ANY($2::uuid[])
                    RETURNING 1
                )
                SELECT count(*) FROM deleted_cases
                """,
                tenant_id,
                deletable_case_ids,
            )
    else:
        # Detach every alert still linked to a tenant case, including alerts
        # excluded from the correlation cohort (suppressed, false positive).
        await conn.execute(
            """
            UPDATE alerts a
               SET case_id=NULL,
                   attached_via=NULL,
                   funnel_stage=CASE
                       WHEN a.funnel_stage IN ('cased','ready_for_jira','jira_pushed') THEN 'triaged'
                       ELSE a.funnel_stage
                   END,
                   correlation_state=CASE
                       WHEN a.correlation_state='cased' THEN NULL
                       ELSE a.correlation_state
                   END,
                   updated_at=now()
             WHERE a.tenant_id=$1 AND a.case_id IS NOT NULL
            """,
            tenant_id,
        )
        await conn.execute("DELETE FROM case_merges WHERE tenant_id=$1", tenant_id)
        await conn.execute("DELETE FROM case_splits WHERE tenant_id=$1", tenant_id)
        await conn.execute(
            """
            UPDATE aisoc_cases
               SET merged_into_case_id=NULL, split_from_case_id=NULL,
                   merged_at=NULL, merged_by=NULL,
                   merge_state='active', updated_at=now()
             WHERE tenant_id=$1
            """,
            tenant_id,
        )
        deleted = await conn.fetchval(
            """
            WITH deleted_cases AS (
                DELETE FROM aisoc_cases
                 WHERE tenant_id=$1
                RETURNING 1
            )
            SELECT count(*) FROM deleted_cases
            """,
            tenant_id,
        )
    await conn.execute("DELETE FROM correlation_reassessment_queue WHERE tenant_id=$1", tenant_id)
    await conn.execute("DELETE FROM correlation_observations WHERE tenant_id=$1", tenant_id)
    await conn.execute("DELETE FROM correlation_decisions WHERE tenant_id=$1", tenant_id)
    await conn.execute(
        """
        UPDATE correlation_rebuild_jobs
           SET deleted_case_count=$3, phase='seeding', phase_processed=0,
               phase_total=eligible_alert_count, total_items=eligible_alert_count,
               progress_percent=30, updated_at=now()
         WHERE id=$1 AND tenant_id=$2
        """,
        job_id,
        tenant_id,
        int(deleted or 0),
    )


async def _seeding_phase(conn: asyncpg.Connection, job: asyncpg.Record) -> None:
    job_id = job["id"]
    tenant_id = job["tenant_id"]
    start = await conn.fetchval(
        "SELECT COALESCE(max(seq),0) FROM correlation_rebuild_items WHERE job_id=$1 AND tenant_id=$2",
        job_id,
        tenant_id,
    )
    rows = await conn.fetch(
        """
        WITH next_items AS (
            SELECT a.id, COALESCE(NULLIF(a.llm_payload->>'event_time','')::timestamptz, a.created_at) AS event_time,
                   COALESCE(a.llm_payload->>'event_time_source','alert_time_fallback') AS event_time_source
              FROM alerts a
             WHERE a.tenant_id=$2
               AND a.llm_payload IS NOT NULL
               AND a.case_id IS NULL
               AND COALESCE(a.correlation_state,'') IS DISTINCT FROM 'suppressed'
               AND COALESCE(a.disposition,'') NOT IN ('false_positive','benign','benign_true_positive')
               AND (
                     NULLIF(BTRIM(COALESCE(a.disposition,'')), '') IS NOT NULL
                     OR a.created_at <= now() - make_interval(secs => $4)
               )
               AND NOT EXISTS (
                   SELECT 1 FROM correlation_rebuild_items i
                    WHERE i.job_id=$1 AND i.tenant_id=$2 AND i.alert_id=a.id
               )
             ORDER BY COALESCE(NULLIF(a.llm_payload->>'event_time','')::timestamptz,a.created_at), a.id
             LIMIT 500
        )
        INSERT INTO correlation_rebuild_items (
            job_id, tenant_id, alert_id, seq, event_time, event_time_source,
            source, state, attempts, last_error
        )
        SELECT $1, $2, id, $3+row_number() OVER (ORDER BY event_time,id),
               event_time, event_time_source, 'cohort', 'pending', 0, NULL
          FROM next_items
        ON CONFLICT (job_id, alert_id) DO NOTHING
        RETURNING alert_id
        """,
        job_id,
        tenant_id,
        int(start or 0),
        int(settings.triage_grace_seconds),
    )
    seeded = await conn.fetchval(
        "SELECT count(*) FROM correlation_rebuild_items WHERE job_id=$1 AND tenant_id=$2",
        job_id,
        tenant_id,
    )
    total = int(job["eligible_alert_count"] or 0)
    await _advance_job(
        conn,
        job_id=job_id,
        tenant_id=tenant_id,
        phase="seeding",
        processed=int(seeded or 0),
        total=int(seeded or 0) if not rows else total,
    )
    if not rows:
        await conn.execute(
            """
            UPDATE correlation_rebuild_jobs
               SET phase='building', phase_processed=0, phase_total=$3,
                   total_items=$3, processed_items=0, failed_items=0,
                   rebuild_started_at=COALESCE(rebuild_started_at,now()),
                   progress_percent=40, updated_at=now()
             WHERE id=$1 AND tenant_id=$2
            """,
            job_id,
            tenant_id,
            int(seeded or 0),
        )


async def _finalizing_phase(conn: asyncpg.Connection, job: asyncpg.Record) -> None:
    job_id = job["id"]
    tenant_id = job["tenant_id"]
    # Re-attach dedup witnesses for rebuilt Cases. Idempotent.
    await conn.execute(
        """
        INSERT INTO case_dedup_witnesses (
            tenant_id, case_id, alert_id, canonical_alert_id,
            observation_key, attached_by, source
        )
        SELECT a.tenant_id,
               w.case_id,
               a.id,
               a.canonical_alert_id,
               (
                   SELECT o.observation_key
                     FROM correlation_observations o
                    WHERE o.tenant_id = a.tenant_id
                      AND a.id = ANY(o.alert_ids)
                    ORDER BY o.observation_key
                    LIMIT 1
               ),
               'rebuild-finalize',
               'rebuild'
          FROM alerts a
          JOIN alerts w
            ON w.tenant_id = a.tenant_id
           AND w.id = a.canonical_alert_id
         WHERE a.tenant_id = $1
           AND a.canonical_alert_id IS NOT NULL
           AND a.id <> a.canonical_alert_id
           AND w.case_id IS NOT NULL
        ON CONFLICT (tenant_id, case_id, alert_id) DO NOTHING
        """,
        tenant_id,
    )
    await conn.execute(
        """
        UPDATE correlation_rebuild_items items
           SET case_id=alerts.case_id,
               outcome=CASE
                   WHEN alerts.case_id IS NOT NULL THEN 'cased'
                   WHEN alerts.correlation_state='no_case' THEN 'no_case'
                   WHEN alerts.correlation_state='deferred' THEN 'deferred'
                   ELSE COALESCE(items.outcome, 'processed')
               END
          FROM alerts
         WHERE alerts.tenant_id=items.tenant_id
           AND alerts.id=items.alert_id
           AND items.job_id=$1
           AND items.tenant_id=$2
        """,
        job_id,
        tenant_id,
    )
    await conn.execute(
        """
        UPDATE correlation_rebuild_jobs jobs
           SET cased_items=(
                   SELECT count(*) FROM correlation_rebuild_items items
                    WHERE items.job_id=jobs.id AND items.tenant_id=jobs.tenant_id
                      AND items.outcome='cased'
               ),
               no_case_items=(
                   SELECT count(*) FROM correlation_rebuild_items items
                    WHERE items.job_id=jobs.id AND items.tenant_id=jobs.tenant_id
                      AND items.outcome='no_case'
               ),
               deferred_items=(
                   SELECT count(*) FROM correlation_rebuild_items items
                    WHERE items.job_id=jobs.id AND items.tenant_id=jobs.tenant_id
                      AND items.outcome='deferred'
               ),
               failed_items=(
                   SELECT count(*) FROM correlation_rebuild_items items
                    WHERE items.job_id=jobs.id AND items.tenant_id=jobs.tenant_id
                      AND items.state='failed'
               )
         WHERE jobs.id=$1 AND jobs.tenant_id=$2
        """,
        job_id,
        tenant_id,
    )
    await conn.execute(
        """
        UPDATE correlation_rebuild_jobs
           SET state=CASE WHEN failed_items>0 THEN 'completed_with_warnings' ELSE 'completed' END,
               phase='done', phase_processed=phase_total,
               progress_percent=100, completed_at=now(),
               recovery_action=NULL, error=NULL, updated_at=now()
         WHERE id=$1 AND tenant_id=$2
        """,
        job_id,
        tenant_id,
    )
    await conn.execute(
        """
        UPDATE correlation_tenant_controls
           SET worker_paused=false, rebuild_generation=NULL, reset_job_id=NULL,
               paused_confirmed_at=now(), updated_at=now()
         WHERE tenant_id=$1 AND reset_job_id=$2
        """,
        tenant_id,
        job_id,
    )


async def run_rebuild_phase_cycle(pool: asyncpg.Pool, tenant_id: UUID) -> RebuildPhaseCycle:
    started = time.perf_counter()
    cycle = RebuildPhaseCycle(False)
    async with pool.acquire() as conn:
        async with conn.transaction():
            await conn.execute(
                "SELECT set_config('app.current_tenant_id', $1, true)",
                str(tenant_id),
            )
            row = await conn.fetchrow(
                """
                SELECT j.*
                  FROM correlation_tenant_controls c
                  JOIN correlation_rebuild_jobs j
                    ON j.id=c.reset_job_id AND j.tenant_id=c.tenant_id
                 WHERE c.tenant_id=$1
                   AND c.worker_paused=true
                   AND j.state IN ('queued','running')
                 FOR UPDATE OF c, j
                """,
                tenant_id,
            )
            if row is None:
                return RebuildPhaseCycle(handled=False)

            phase = row["phase"]
            job_id = row["id"]
            try:
                # A nested transaction creates a savepoint so a failed phase can
                # roll back cleanly and record a terminal failure state instead
                # of leaving the job stuck in running/paused forever.
                async with conn.transaction():
                    # Destructive rebuild phases opt in for this transaction only;
                    # the flags are transaction-local and vanish on commit/rollback.
                    await conn.execute("SELECT set_config('aisoc.allow_case_unlink','on',true)")
                    await conn.execute("SELECT set_config('aisoc.allow_case_delete','on',true)")
                    if row["cancel_requested"]:
                        destructive_started = phase not in {"pausing", "archiving"}
                        await conn.execute(
                            """
                            UPDATE correlation_rebuild_jobs
                               SET state=$3,
                                   phase=$4,
                                   recovery_action=$5,
                                   completed_at=now(),
                                   updated_at=now()
                             WHERE id=$1 AND tenant_id=$2
                            """,
                            job_id,
                            tenant_id,
                            "cancelled_after_reset" if destructive_started else "cancelled",
                            "recovery_required" if destructive_started else "done",
                            "continue_or_recover" if destructive_started else None,
                        )
                        await conn.execute(
                            """
                            UPDATE correlation_tenant_controls
                               SET worker_paused=false, rebuild_generation=NULL,
                                   reset_job_id=NULL, paused_confirmed_at=now(),
                                   updated_at=now()
                             WHERE tenant_id=$1 AND reset_job_id=$2
                            """,
                            tenant_id,
                            job_id,
                        )
                        return RebuildPhaseCycle(True, "cancelled", _as_uuid(job_id))
                    if phase == "pausing":
                        await conn.execute(
                            """
                            UPDATE correlation_tenant_controls
                               SET paused_confirmed_at=now(), updated_at=now()
                             WHERE tenant_id=$1 AND reset_job_id=$2
                            """,
                            tenant_id,
                            job_id,
                        )
                        await conn.execute(
                            """
                            UPDATE correlation_rebuild_jobs
                               SET state='running', phase='archiving', phase_processed=0,
                                   phase_total=expected_case_count+eligible_alert_count,
                                   progress_percent=5, updated_at=now()
                             WHERE id=$2 AND tenant_id=$1
                            """,
                            tenant_id,
                            job_id,
                        )
                    elif phase == "archiving":
                        await _archive_phase(conn, row)
                    elif phase == "detaching":
                        await _detaching_phase(conn, row)
                    elif phase == "deleting":
                        await _deleting_phase(conn, row)
                    elif phase == "seeding":
                        await _seeding_phase(conn, row)
                    elif phase == "finalizing":
                        await _finalizing_phase(conn, row)
            except Exception as exc:
                sanitized = str(exc).replace("\r", " ").replace("\n", " ")[:500]
                logger.error(
                    "correlation.rebuild_phase_failed",
                    tenant=str(tenant_id),
                    job_id=str(job_id),
                    phase=phase,
                    error_type=type(exc).__name__,
                    error=sanitized,
                )
                await conn.execute(
                    """
                    UPDATE correlation_rebuild_jobs
                       SET state='failed', phase='recovery_required',
                           recovery_action='retry', error=$3,
                           completed_at=now(), updated_at=now()
                     WHERE id=$1 AND tenant_id=$2 AND state IN ('queued','running')
                    """,
                    job_id,
                    tenant_id,
                    sanitized,
                )
                await conn.execute(
                    """
                    UPDATE correlation_tenant_controls
                       SET worker_paused=false, rebuild_generation=NULL,
                           reset_job_id=NULL, paused_confirmed_at=now(),
                           updated_at=now()
                     WHERE tenant_id=$1 AND reset_job_id=$2
                    """,
                    tenant_id,
                    job_id,
                )
            updated = await conn.fetchrow(
                """
                SELECT state, phase, progress_percent, phase_processed, phase_total
                  FROM correlation_rebuild_jobs
                 WHERE id=$1 AND tenant_id=$2
                """,
                job_id,
                tenant_id,
            )
            cycle = RebuildPhaseCycle(
                True,
                str(updated["phase"]),
                _as_uuid(job_id),
                int(updated["progress_percent"] or 0),
                int(updated["phase_processed"] or 0),
                int(updated["phase_total"] or 0),
            )

    if cycle.handled:
        logger.info(
            "correlation.rebuild_phase_cycle_complete",
            tenant=str(tenant_id),
            job_id=str(cycle.job_id) if cycle.job_id else None,
            phase=cycle.phase,
            processed=cycle.phase_processed,
            total=cycle.phase_total,
            progress_percent=cycle.progress_percent,
            duration_ms=round((time.perf_counter() - started) * 1000, 1),
        )
    return cycle


__all__ = ["REBUILD_PHASES", "RebuildPhaseCycle", "run_rebuild_phase_cycle"]
