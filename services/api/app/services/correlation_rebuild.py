"""Tenant-wide correlation reset/rebuild orchestration."""

from __future__ import annotations

import gzip
import hashlib
import json
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import structlog
from fastapi import HTTPException
from sqlalchemy import text

from app.core.config import settings


_SCOPE_ALL = "all_cases"
_SCOPE_UNTOUCH = "engine_untouched_only"
_TOKEN_TTL_SECONDS = 10 * 60

logger = structlog.get_logger()


async def preview_correlation_rebuild(db: Any, user: Any, *, scope: str):
    """Read-only preview: counts, external state and server-bound confirmation."""
    if scope not in {_SCOPE_ALL, _SCOPE_UNTOUCH}:
        raise HTTPException(status_code=422, detail="invalid rebuild scope")

    tenant_id = user.tenant_id

    case_result = await db.execute(
        text("SELECT count(*) FROM aisoc_cases WHERE tenant_id=:tenant_id"),
        {"tenant_id": tenant_id},
    )
    case_count = int(case_result.scalar() or 0)

    analyst_result = await db.execute(text("""
        SELECT count(*) FROM aisoc_cases c
        WHERE c.tenant_id=:tenant_id
          AND (
               c.created_by IS DISTINCT FROM 'correlation-engine'
               OR c.status IS DISTINCT FROM 'new'
               OR EXISTS (SELECT 1 FROM aisoc_case_comments co WHERE co.tenant_id=:tenant_id AND co.case_id=c.id)
               OR EXISTS (SELECT 1 FROM aisoc_case_tasks ct WHERE ct.tenant_id=:tenant_id AND ct.case_id=c.id)
               OR c.merged_into_case_id IS NOT NULL
               OR c.split_from_case_id IS NOT NULL
          )
    """), {"tenant_id": tenant_id})
    analyst_touched = int(analyst_result.scalar() or 0)

    # Must match the correlation worker's claim/rebuild filters exactly:
    # llm_payload, not deduplicated/canonical, not suppressed, disposition
    # filter and the triage grace window. In engine_untouched_only scope,
    # alerts in retained analyst cases stay cased and are not rebuild items.
    eligible_scope_filter = ""
    if scope == _SCOPE_UNTOUCH:
        eligible_scope_filter = """
          AND (
              a.case_id IS NULL
              OR NOT EXISTS (
                  SELECT 1 FROM aisoc_cases c
                   WHERE c.tenant_id=:tenant_id
                     AND c.id=a.case_id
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
          )
        """
    # Dedup may run before or after correlation; include marked losers in rebuild analysis.
    eligible_result = await db.execute(text(f"""
        SELECT count(*) FROM alerts a
        WHERE a.tenant_id=:tenant_id
          AND a.llm_payload IS NOT NULL
          AND COALESCE(a.correlation_state,'') IS DISTINCT FROM 'suppressed'
          AND COALESCE(a.disposition,'') NOT IN ('false_positive','benign','benign_true_positive')
          AND (
                NULLIF(BTRIM(COALESCE(a.disposition,'')), '') IS NOT NULL
                OR a.created_at <= now() - make_interval(secs => :triage_grace_seconds)
          )
          {eligible_scope_filter}
    """), {
        "tenant_id": tenant_id,
        "triage_grace_seconds": int(settings.AISOC_CORRELATION_TRIAGE_GRACE_SECONDS),
    })
    eligible = int(eligible_result.scalar() or 0)

    total_alert_result = await db.execute(
        text("SELECT count(*) FROM alerts WHERE tenant_id=:tenant_id"),
        {"tenant_id": tenant_id},
    )
    total_alerts = int(total_alert_result.scalar() or 0)

    dedup_result = await db.execute(
        text("SELECT count(*) FROM alerts WHERE tenant_id=:tenant_id AND funnel_stage='deduplicated'"),
        {"tenant_id": tenant_id},
    )
    dedup = int(dedup_result.scalar() or 0)

    suppressed_result = await db.execute(
        text("SELECT count(*) FROM alerts WHERE tenant_id=:tenant_id AND correlation_state='suppressed'"),
        {"tenant_id": tenant_id},
    )
    suppressed = int(suppressed_result.scalar() or 0)

    merged_result = await db.execute(
        text("SELECT count(*) FROM aisoc_cases WHERE tenant_id=:tenant_id AND merge_state='merged'"),
        {"tenant_id": tenant_id},
    )
    merged = int(merged_result.scalar() or 0)

    external_result = await db.execute(text("""
        SELECT count(*) FROM case_external_refs r
        JOIN aisoc_cases c ON c.id=r.case_id AND c.tenant_id=:tenant_id
    """), {"tenant_id": tenant_id})
    external_refs = int(external_result.scalar() or 0)

    jira_result = await db.execute(
        text("SELECT count(*) FROM alerts WHERE tenant_id=:tenant_id AND funnel_stage='jira_pushed'"),
        {"tenant_id": tenant_id},
    )
    jira = int(jira_result.scalar() or 0)

    comments_result = await db.execute(
        text("SELECT count(*) FROM aisoc_case_comments WHERE tenant_id=:tenant_id"),
        {"tenant_id": tenant_id},
    )
    comments = int(comments_result.scalar() or 0)

    tasks_result = await db.execute(
        text("SELECT count(*) FROM aisoc_case_tasks WHERE tenant_id=:tenant_id"),
        {"tenant_id": tenant_id},
    )
    tasks = int(tasks_result.scalar() or 0)

    tenant_result = await db.execute(
        text("SELECT slug FROM tenants WHERE id=:tenant_id"),
        {"tenant_id": tenant_id},
    )
    tenant_row = tenant_result.mappings().first()
    tenant_slug = str(tenant_row["slug"] if tenant_row and tenant_row["slug"] else str(tenant_id))
    fingerprint_source = f"{tenant_id}|{scope}|{case_count}|{total_alerts}|{eligible}|{analyst_touched}|{external_refs}|{jira}"
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    expires_at = datetime.now(UTC) + timedelta(seconds=_TOKEN_TTL_SECONDS)
    generation = uuid.uuid4()

    active_result = await db.execute(text("""
        SELECT id, state, phase
          FROM correlation_rebuild_jobs
         WHERE tenant_id=:tenant_id
           AND state NOT IN ('completed','completed_with_warnings','failed','cancelled','cancelled_after_reset')
         ORDER BY created_at DESC
         LIMIT 1
         FOR UPDATE
    """), {"tenant_id": tenant_id})
    active_row = active_result.mappings().first()

    if active_row and active_row["state"] != "confirm_required":
        raise HTTPException(
            status_code=409,
            detail="A correlation rebuild is already active; cancel it or wait for it to finish",
        )

    if active_row:
        job_result = await db.execute(text("""
            UPDATE correlation_rebuild_jobs
               SET scope=:scope,
                   requested_by=:requested_by,
                   generation=:generation,
                   state='confirm_required',
                   phase='preview',
                   cancel_requested=false,
                   confirmation_token_hash=:token_hash,
                   confirmation_expires_at=:expires_at,
                   confirmation_phrase=:phrase,
                   expected_case_count=:cases,
                   expected_alert_count=:alerts,
                   eligible_alert_count=:eligible,
                   warnings=CAST(:warnings AS jsonb),
                   updated_at=now()
             WHERE id=:active_job_id AND tenant_id=:tenant_id
         RETURNING id
        """), {
        "tenant_id": tenant_id,
        "scope": scope,
        "requested_by": user.user_id,
        "generation": generation,
        "token_hash": token_hash,
        "expires_at": expires_at,
        "phrase": f"RESET {tenant_slug} CORRELATION {case_count} CASES",
        "cases": case_count,
        "alerts": total_alerts,
        "eligible": eligible,
            "active_job_id": active_row["id"],
            "warnings": json.dumps([
                "Cases and Case-linked data are archived before deletion.",
                "Remote Jira/ServiceNow tickets are not deleted.",
                "This reset does not delete connector data or raw events.",
            ]),
        })
    else:
        job_result = await db.execute(text("""
            INSERT INTO correlation_rebuild_jobs (
                tenant_id, kind, scope, requested_by, generation, state, phase,
                confirmation_token_hash, confirmation_expires_at, confirmation_phrase,
                expected_case_count, expected_alert_count, eligible_alert_count,
                warnings, created_at, updated_at
            ) VALUES (
                :tenant_id, 'reset_rebuild', :scope, :requested_by, :generation,
                'confirm_required', 'preview', :token_hash, :expires_at, :phrase,
                :cases, :alerts, :eligible, CAST(:warnings AS jsonb), now(), now()
            ) RETURNING id
        """), {
            "tenant_id": tenant_id,
            "scope": scope,
            "requested_by": user.user_id,
            "generation": generation,
            "token_hash": token_hash,
            "expires_at": expires_at,
            "phrase": f"RESET {tenant_slug} CORRELATION {case_count} CASES",
            "cases": case_count,
            "alerts": total_alerts,
            "eligible": eligible,
            "warnings": json.dumps([
                "Cases and Case-linked data are archived before deletion.",
                "Remote Jira/ServiceNow tickets are not deleted.",
                "This reset does not delete connector data or raw events.",
            ]),
        })
    row = job_result.mappings().first()
    await db.commit()
    logger.info(
        "correlation_rebuild.preview_ready",
        tenant=str(tenant_id),
        job_id=str(row["id"]),
        scope=scope,
        cases=case_count,
        alerts=total_alerts,
        eligible_alerts=eligible,
    )

    warning_list = [
        "Cases and Case-linked data are archived before deletion.",
        "Remote Jira/ServiceNow tickets are not deleted.",
        "This reset does not delete connector data or raw events.",
    ]
    if external_refs:
        warning_list.insert(0, f"{external_refs} external ticket reference(s) are present.")
    if jira:
        warning_list.insert(0, f"{jira} alert(s) are in jira_pushed state.")

    return {
        "job_id": row["id"],
        "tenant_slug": tenant_slug,
        "scope": scope,
        "analyst_touched_case_count": analyst_touched,
        "engine_untouched_case_count": max(0, case_count - analyst_touched),
        "human_constraint_count": 0,
        "case_count": case_count,
        "alert_count": total_alerts,
        "eligible_alert_count": eligible,
        "deduplicated_alert_count": dedup,
        "suppressed_alert_count": suppressed,
        "merged_case_count": merged,
        "external_ref_count": external_refs,
        "jira_pushed_alert_count": jira,
        "comments_count": comments,
        "tasks_count": tasks,
        "confirmation_phrase": f"RESET {tenant_slug} CORRELATION {case_count} CASES",
        "confirmation_token": token,
        "expires_at": expires_at,
        "warnings": warning_list,
    }


async def _legacy_execute_correlation_rebuild(
    db: Any,
    user: Any,
    *,
    job_id: uuid.UUID,
    confirmation_token: str,
    confirmation_phrase: str,
    acknowledge_external_state: bool,
    acknowledge_analyst_work: bool,
) -> dict:
    tenant_id = user.tenant_id
    job_result = await db.execute(text("""
        SELECT * FROM correlation_rebuild_jobs
        WHERE id=:job_id AND tenant_id=:tenant_id
        FOR UPDATE
    """), {"job_id": job_id, "tenant_id": tenant_id})
    row = job_result.mappings().first()
    if not row:
        raise HTTPException(status_code=404, detail="rebuild job not found")
    if row["state"] != "confirm_required":
        if row["state"] in {"queued", "running", "paused", "completed", "completed_with_warnings", "failed", "cancelled"}:
            return {"job_id": str(job_id), "state": row["state"], "idempotent": True}
        raise HTTPException(status_code=409, detail="rebuild job is not awaiting confirmation")

    expires_at = row["confirmation_expires_at"]
    if isinstance(expires_at, datetime) and expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    if expires_at is None or expires_at < datetime.now(UTC):
        raise HTTPException(status_code=409, detail="confirmation expired")

    token_hash = hashlib.sha256(confirmation_token.encode("utf-8")).hexdigest()
    if token_hash != row["confirmation_token_hash"]:
        raise HTTPException(status_code=409, detail="confirmation token mismatch")
    if confirmation_phrase != row["confirmation_phrase"]:
        raise HTTPException(status_code=409, detail="confirmation phrase mismatch")

    external_result = await db.execute(text("""
        SELECT count(*) FROM case_external_refs r
        JOIN aisoc_cases c ON c.id=r.case_id AND c.tenant_id=:tenant_id
    """), {"tenant_id": tenant_id})
    external_count = int(external_result.scalar() or 0)
    if external_count and not acknowledge_external_state:
        raise HTTPException(status_code=409, detail="external state acknowledgement required")

    analyst_result = await db.execute(text("""
        SELECT count(*) FROM aisoc_cases c
        WHERE c.tenant_id=:tenant_id
          AND (c.created_by IS DISTINCT FROM 'correlation-engine' OR c.status IS DISTINCT FROM 'new')
    """), {"tenant_id": tenant_id})
    analyst_count = int(analyst_result.scalar() or 0)
    if analyst_count and not acknowledge_analyst_work:
        raise HTTPException(status_code=409, detail="analyst work acknowledgement required")

    # Snapshot and reset are checkpointed as one database transaction, because
    # archive-before-delete and all ownership/state transitions must be atomic.
    # Membership/delete guards opt in for this transaction only.
    await db.execute(text("SELECT set_config('aisoc.allow_case_unlink','on',true)"))
    await db.execute(text("SELECT set_config('aisoc.allow_case_delete','on',true)"))
    await db.execute(text("""
        UPDATE correlation_rebuild_jobs
        SET state='running', phase='pausing', cancel_requested=false,
            reset_started_at=COALESCE(reset_started_at, now()),
            confirmation_token_hash=NULL,
            updated_at=now()
        WHERE id=:job_id AND tenant_id=:tenant_id
    """), {"job_id": job_id, "tenant_id": tenant_id})

    await db.execute(text("""
        INSERT INTO correlation_tenant_controls (
            tenant_id, reset_job_id, worker_paused, rebuild_generation,
            pause_requested_at, paused_confirmed_at, updated_at
        ) VALUES (
            :tenant_id, :job_id, TRUE, :generation, now(), now(), now()
        )
        ON CONFLICT (tenant_id) DO UPDATE SET
            reset_job_id=EXCLUDED.reset_job_id,
            worker_paused=TRUE,
            rebuild_generation=EXCLUDED.rebuild_generation,
            pause_requested_at=now(),
            paused_confirmed_at=now(),
            updated_at=now()
    """), {
        "tenant_id": tenant_id,
        "job_id": job_id,
        "generation": row["generation"],
    })

    # Archive every tenant Case in a bounded, checksum-recorded set.
    case_result = await db.execute(text("""
        SELECT * FROM aisoc_cases WHERE tenant_id=:tenant_id
    """), {"tenant_id": tenant_id})
    case_rows = case_result.mappings().all()
    for case_row in case_rows:
        payload = dict(case_row)
        raw = json.dumps(payload, default=str, sort_keys=True).encode("utf-8")
        compressed = gzip.compress(raw)
        digest = hashlib.sha256(compressed).hexdigest()
        await db.execute(text("""
            INSERT INTO correlation_rebuild_archives (
                job_id, tenant_id, resource_type, resource_id,
                payload, payload_sha256, encoding, expires_at
            ) VALUES (
                :job_id, :tenant_id, 'aisoc_case', :resource_id,
                :payload, :digest, 'json.gz', now() + interval '90 days'
            ) ON CONFLICT (job_id, resource_type, resource_id) DO NOTHING
        """), {
            "job_id": job_id,
            "tenant_id": tenant_id,
            "resource_id": str(payload["id"]),
            "payload": compressed,
            "digest": digest,
        })

    # Snapshot every eligible alert's pre-reset state.
    alert_result = await db.execute(text("""
        SELECT * FROM alerts
        WHERE tenant_id=:tenant_id
          AND llm_payload IS NOT NULL
    """), {"tenant_id": tenant_id})
    alert_rows = alert_result.mappings().all()
    for alert_row in alert_rows:
        raw = json.dumps(dict(alert_row), default=str, sort_keys=True).encode("utf-8")
        compressed = gzip.compress(raw)
        digest = hashlib.sha256(compressed).hexdigest()
        await db.execute(text("""
            INSERT INTO correlation_rebuild_alert_snapshots (
                job_id, tenant_id, alert_id, pre_reset_state, payload_sha256, expires_at
            ) VALUES (
                :job_id, :tenant_id, :alert_id, :payload, :digest,
                now() + interval '90 days'
            ) ON CONFLICT (job_id, alert_id) DO NOTHING
        """), {
            "job_id": job_id,
            "tenant_id": tenant_id,
            "alert_id": alert_row["id"],
            "payload": compressed,
            "digest": digest,
        })

    await db.execute(text("""
        UPDATE correlation_rebuild_jobs
        SET archived_case_count=:archived,
            phase='detaching', updated_at=now()
        WHERE id=:job_id AND tenant_id=:tenant_id
    """), {
        "job_id": job_id,
        "tenant_id": tenant_id,
        "archived": len(case_rows),
    })

    # Remove merge/split RESTRICT lineage before deleting Cases.
    await db.execute(text("DELETE FROM case_merges WHERE tenant_id=:tenant_id"), {"tenant_id": tenant_id})
    await db.execute(text("DELETE FROM case_splits WHERE tenant_id=:tenant_id"), {"tenant_id": tenant_id})

    await db.execute(text("""
        UPDATE aisoc_cases
        SET merged_into_case_id=NULL,
            split_from_case_id=NULL,
            merged_at=NULL,
            merged_by=NULL,
            merge_state='active',
            updated_at=now()
        WHERE tenant_id=:tenant_id
    """), {"tenant_id": tenant_id})

    reset_where = """
        a.tenant_id=:tenant_id
        AND a.correlation_state IS DISTINCT FROM 'suppressed'
        AND COALESCE(a.disposition, '') NOT IN ('false_positive','benign','benign_true_positive')
        AND a.llm_payload IS NOT NULL
    """
    if row["scope"] == _SCOPE_UNTOUCH:
        reset_where += """
          AND NOT EXISTS (
              SELECT 1 FROM aisoc_cases c
              WHERE c.tenant_id=:tenant_id
                AND c.id=a.case_id
                AND (
                  c.created_by IS DISTINCT FROM 'correlation-engine'
                  OR c.status IS DISTINCT FROM 'new'
                )
          )
        """

    reset_result = await db.execute(text(f"""
        UPDATE alerts a
           SET case_id=NULL,
               attached_via=NULL,
               funnel_stage=CASE
                 WHEN a.funnel_stage IN ('cased','ready_for_jira') THEN 'triaged'
                 WHEN a.funnel_stage='jira_pushed' AND :acknowledge_external_state THEN 'triaged'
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
         WHERE {reset_where}
    """), {
        "tenant_id": tenant_id,
        "acknowledge_external_state": acknowledge_external_state,
    }, execution_options={"timeout": 300})

    detached_result = await db.execute(text("""
        SELECT count(*) FROM alerts
        WHERE tenant_id=:tenant_id AND case_id IS NULL
    """), {"tenant_id": tenant_id})
    detached_count = int(detached_result.scalar() or 0)

    # Delete tenant Cases after the archive and alert snapshot complete.
    if row["scope"] == _SCOPE_UNTOUCH:
        deleted_result = await db.execute(text("""
            SELECT count(*) FROM aisoc_cases
            WHERE tenant_id=:tenant_id
              AND created_by='correlation-engine'
              AND status='new'
              AND merge_state='active'
        """), {"tenant_id": tenant_id})
        deleted_count = int(deleted_result.scalar() or 0)
        await db.execute(text("""
            DELETE FROM aisoc_cases c
            WHERE c.tenant_id=:tenant_id
              AND c.created_by='correlation-engine'
              AND c.status='new'
              AND c.merge_state='active'
        """), {"tenant_id": tenant_id})
    else:
        deleted_result = await db.execute(text("""
            SELECT count(*) FROM aisoc_cases WHERE tenant_id=:tenant_id
        """), {"tenant_id": tenant_id})
        deleted_count = int(deleted_result.scalar() or 0)
        await db.execute(text("DELETE FROM aisoc_cases WHERE tenant_id=:tenant_id"), {"tenant_id": tenant_id})

    await db.execute(text("DELETE FROM correlation_reassessment_queue WHERE tenant_id=:tenant_id"), {"tenant_id": tenant_id})

    # Rebuild item cohort: eligible canonical alerts with payload and no suppression.
    await db.execute(text("""
        INSERT INTO correlation_rebuild_items (
            job_id, tenant_id, alert_id, seq, event_time, event_time_source,
            source, state, attempts, last_error
        )
        SELECT :job_id,
               :tenant_id,
               a.id,
               row_number() OVER (
                   ORDER BY COALESCE(
                       NULLIF(a.llm_payload->>'event_time','')::timestamptz,
                       a.created_at
                   ), a.id
               ),
               COALESCE(NULLIF(a.llm_payload->>'event_time','')::timestamptz, a.created_at),
               COALESCE(a.llm_payload->>'event_time_source','alert_time_fallback'),
               'cohort', 'pending', 0, NULL
        FROM alerts a
        WHERE a.tenant_id=:tenant_id
          AND a.llm_payload IS NOT NULL
          AND COALESCE(a.correlation_state,'') IS DISTINCT FROM 'suppressed'
          AND COALESCE(a.disposition,'') NOT IN ('false_positive','benign','benign_true_positive')
        ON CONFLICT (job_id, alert_id) DO NOTHING
    """), {"job_id": job_id, "tenant_id": tenant_id})

    item_result = await db.execute(
        text("SELECT count(*) FROM correlation_rebuild_items WHERE job_id=:job_id AND tenant_id=:tenant_id"),
        {"job_id": job_id, "tenant_id": tenant_id},
    )
    item_count = int(item_result.scalar() or 0)

    await db.execute(text("""
        UPDATE correlation_rebuild_jobs
        SET state='running', phase='seeding', detached_alert_count=:detached,
            deleted_case_count=:deleted, total_items=:items, processed_items=0,
            rebuild_started_at=COALESCE(rebuild_started_at, now()), updated_at=now()
        WHERE id=:job_id AND tenant_id=:tenant_id
    """), {
        "job_id": job_id,
        "tenant_id": tenant_id,
        "detached": detached_count,
        "deleted": deleted_count,
        "items": item_count,
    })

    await db.commit()
    return {"job_id": str(job_id), "state": "running", "phase": "seeding", "total_items": item_count, "idempotent": False}


async def execute_correlation_rebuild(
    db: Any,
    user: Any,
    *,
    job_id: uuid.UUID,
    confirmation_token: str,
    confirmation_phrase: str,
    acknowledge_external_state: bool,
    acknowledge_analyst_work: bool,
) -> dict:
    tenant_id = user.tenant_id
    job_result = await db.execute(text("""
        SELECT * FROM correlation_rebuild_jobs
        WHERE id=:job_id AND tenant_id=:tenant_id
        FOR UPDATE
    """), {"job_id": job_id, "tenant_id": tenant_id})
    row = job_result.mappings().first()
    if not row:
        raise HTTPException(status_code=404, detail="rebuild job not found")
    if row["state"] != "confirm_required":
        if row["state"] in {
            "queued", "running", "paused", "completed", "completed_with_warnings", "failed", "cancelled"
        }:
            return {"job_id": str(job_id), "state": row["state"], "idempotent": True}
        raise HTTPException(status_code=409, detail="rebuild job is not awaiting confirmation")

    expires_at = row["confirmation_expires_at"]
    if isinstance(expires_at, datetime) and expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    if expires_at is None or expires_at < datetime.now(UTC):
        raise HTTPException(status_code=409, detail="confirmation expired")

    token_hash = hashlib.sha256(confirmation_token.encode("utf-8")).hexdigest()
    if token_hash != row["confirmation_token_hash"]:
        raise HTTPException(status_code=409, detail="confirmation token mismatch")
    if confirmation_phrase != row["confirmation_phrase"]:
        raise HTTPException(status_code=409, detail="confirmation phrase mismatch")

    if not acknowledge_external_state:
        external_result = await db.execute(text("""
            SELECT count(*) FROM case_external_refs r
            JOIN aisoc_cases c ON c.id=r.case_id AND c.tenant_id=:tenant_id
        """), {"tenant_id": tenant_id})
        if int(external_result.scalar() or 0):
            raise HTTPException(status_code=409, detail="external state acknowledgement required")
    if not acknowledge_analyst_work:
        analyst_result = await db.execute(text("""
            SELECT count(*) FROM aisoc_cases
            WHERE tenant_id=:tenant_id
              AND (created_by IS DISTINCT FROM 'correlation-engine' OR status IS DISTINCT FROM 'new')
        """), {"tenant_id": tenant_id})
        if int(analyst_result.scalar() or 0):
            raise HTTPException(status_code=409, detail="analyst work acknowledgement required")

    await db.execute(text("""
        UPDATE correlation_rebuild_jobs
           SET state='queued', phase='pausing', cancel_requested=false,
               reset_started_at=COALESCE(reset_started_at, now()),
               confirmation_token_hash=NULL, updated_at=now()
         WHERE id=:job_id AND tenant_id=:tenant_id
    """), {"job_id": job_id, "tenant_id": tenant_id})
    await db.execute(text("""
        INSERT INTO correlation_tenant_controls (
            tenant_id, reset_job_id, worker_paused, rebuild_generation,
            pause_requested_at, paused_confirmed_at, updated_at
        ) VALUES (
            :tenant_id, :job_id, true, :generation, now(), NULL, now()
        )
        ON CONFLICT (tenant_id) DO UPDATE SET
            reset_job_id=EXCLUDED.reset_job_id,
            worker_paused=true,
            rebuild_generation=EXCLUDED.rebuild_generation,
            pause_requested_at=now(),
            paused_confirmed_at=NULL,
            updated_at=now()
    """), {
        "tenant_id": tenant_id,
        "job_id": job_id,
        "generation": row["generation"],
    })
    await db.commit()
    logger.info(
        "correlation_rebuild.queued",
        tenant=str(tenant_id),
        job_id=str(job_id),
        phase="pausing",
        eligible_alerts=int(row["eligible_alert_count"] or 0),
    )
    return {
        "job_id": str(job_id),
        "state": "queued",
        "phase": "pausing",
        "total_items": int(row["eligible_alert_count"] or 0),
        "idempotent": False,
    }


async def get_correlation_rebuild_progress(db: Any, user: Any, *, job_id: uuid.UUID | None):
    tenant_id = user.tenant_id
    if job_id is None:
        progress_result = await db.execute(text("""
            SELECT * FROM correlation_rebuild_jobs
            WHERE tenant_id=:tenant_id
              AND state != 'confirm_required'
              AND (
                    state IN ('queued','running','paused')
                    OR (
                        state IN ('completed','completed_with_warnings','failed')
                        AND updated_at >= now() - interval '5 minutes'
                    )
                  )
            ORDER BY
              CASE WHEN state IN ('queued','running','paused') THEN 0 ELSE 1 END,
              updated_at DESC
            LIMIT 1
        """), {"tenant_id": tenant_id})
        row = progress_result.mappings().first()
    else:
        progress_result = await db.execute(text("""
            SELECT * FROM correlation_rebuild_jobs WHERE id=:job_id AND tenant_id=:tenant_id
        """), {"job_id": job_id, "tenant_id": tenant_id})
        row = progress_result.mappings().first()
    if not row:
        return None

    control_result = await db.execute(text("""
        SELECT worker_paused
          FROM correlation_tenant_controls
         WHERE tenant_id=:tenant_id
    """), {"tenant_id": tenant_id})
    control = control_result.mappings().first()

    phase_index = {
        "preview": 1,
        "queued": 1,
        "pausing": 2,
        "archiving": 3,
        "detaching": 4,
        "deleting": 5,
        "seeding": 6,
        "building": 7,
        "consolidating": 8,
        "recovery_required": 9,
        "finalizing": 9,
        "done": 9,
    }.get(row["phase"], 1)

    return {
        "job_id": row["id"],
        "tenant_id": tenant_id,
        "state": row["state"],
        "phase": row["phase"],
        "recovery_action": row.get("recovery_action"),
        "worker_paused": bool(control and control["worker_paused"]),
        "phase_index": phase_index,
        "phase_count": 9,
        "total_items": row["total_items"],
        "processed_items": row["processed_items"],
        "progress_percent": row["progress_percent"],
        "cased_items": row["cased_items"],
        "no_case_items": row["no_case_items"],
        "deferred_items": row["deferred_items"],
        "failed_items": row["failed_items"],
        "handed_off_items": row["handed_off_items"],
        "late_arrival_items": row["late_arrival_items"],
        "cases_created": row["cases_created"],
        "cases_reused": row["cases_reused"],
        "current_batch": row["current_batch"],
        "current_alert_id": row["current_alert_id"],
        "throughput_per_minute": None,
        "eta_seconds": None,
        "last_error": row["error"],
        "started_at": row["reset_started_at"],
        "updated_at": row["updated_at"],
    }


async def list_correlation_rebuild_history(
    db: Any, user: Any, *, limit: int = 25
) -> list[dict]:
    """Past reset/rebuild jobs for the tenant, newest first."""
    capped = max(1, min(int(limit or 25), 100))
    result = await db.execute(
        text("""
            SELECT id, kind, scope, state, phase, recovery_action,
                   expected_case_count, expected_alert_count, eligible_alert_count,
                   archived_case_count, deleted_case_count, detached_alert_count,
                   total_items, processed_items, cased_items, no_case_items,
                   deferred_items, failed_items, cases_created, cases_reused,
                   progress_percent, error, cancel_requested,
                   created_at, reset_started_at, rebuild_started_at,
                   completed_at, updated_at
              FROM correlation_rebuild_jobs
             WHERE tenant_id=:tenant_id
               AND state != 'confirm_required'
             ORDER BY created_at DESC
             LIMIT :limit
        """),
        {"tenant_id": user.tenant_id, "limit": capped},
    )
    rows = result.mappings().all()
    return [
        {
            "job_id": row["id"],
            "kind": row["kind"],
            "scope": row["scope"],
            "state": row["state"],
            "phase": row["phase"],
            "recovery_action": row["recovery_action"],
            "expected_case_count": int(row["expected_case_count"] or 0),
            "expected_alert_count": int(row["expected_alert_count"] or 0),
            "eligible_alert_count": int(row["eligible_alert_count"] or 0),
            "archived_case_count": int(row["archived_case_count"] or 0),
            "deleted_case_count": int(row["deleted_case_count"] or 0),
            "detached_alert_count": int(row["detached_alert_count"] or 0),
            "total_items": int(row["total_items"] or 0),
            "processed_items": int(row["processed_items"] or 0),
            "cased_items": int(row["cased_items"] or 0),
            "no_case_items": int(row["no_case_items"] or 0),
            "deferred_items": int(row["deferred_items"] or 0),
            "failed_items": int(row["failed_items"] or 0),
            "cases_created": int(row["cases_created"] or 0),
            "cases_reused": int(row["cases_reused"] or 0),
            "progress_percent": int(row["progress_percent"] or 0),
            "error": row["error"],
            "cancel_requested": bool(row["cancel_requested"]),
            "created_at": row["created_at"],
            "started_at": row["reset_started_at"] or row["created_at"],
            "rebuild_started_at": row["rebuild_started_at"],
            "completed_at": row["completed_at"],
            "updated_at": row["updated_at"],
        }
        for row in rows
    ]


async def cancel_correlation_rebuild(db: Any, user: Any, *, job_id: uuid.UUID) -> dict:
    cancel_result = await db.execute(text("""
        SELECT * FROM correlation_rebuild_jobs
        WHERE id=:job_id AND tenant_id=:tenant_id
        FOR UPDATE
    """), {"job_id": job_id, "tenant_id": user.tenant_id})
    row = cancel_result.mappings().first()
    if not row:
        raise HTTPException(status_code=404, detail="rebuild job not found")
    terminal_states = {
        "completed", "completed_with_warnings", "failed", "cancelled", "cancelled_after_reset"
    }
    if row["state"] in terminal_states:
        await db.rollback()
        return {"job_id": str(job_id), "state": row["state"], "cancel_requested": False}
    if row["state"] in {"queued", "running", "paused"}:
        await db.execute(text("""
            UPDATE correlation_rebuild_jobs
               SET cancel_requested=true, updated_at=now()
             WHERE id=:job_id AND tenant_id=:tenant_id
        """), {"job_id": job_id, "tenant_id": user.tenant_id})
    else:
        await db.execute(text("""
            UPDATE correlation_rebuild_jobs SET state='cancelled', recovery_action='none', updated_at=now()
            WHERE id=:job_id AND tenant_id=:tenant_id
        """), {"job_id": job_id, "tenant_id": user.tenant_id})
        await db.execute(text("""
            UPDATE correlation_tenant_controls SET worker_paused=false, rebuild_generation=NULL,
            reset_job_id=NULL, updated_at=now()
            WHERE tenant_id=:tenant_id
        """), {"tenant_id": user.tenant_id})
    await db.commit()
    logger.info(
        "correlation_rebuild.cancel_requested",
        tenant=str(user.tenant_id),
        job_id=str(job_id),
        phase=row["phase"],
    )
    return {"job_id": str(job_id), "state": "cancel_requested"}
