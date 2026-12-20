"""SQL ownership, observation and terminal commits. No HTTP or model work here."""

import hashlib
import json
import random
from uuid import uuid4

from .intents import Denied, authority, scope


async def claim(pool, policy, tenant=None, *, executor=False):
    if not policy.coordinator_enabled:
        return None
    allowed = [w for w in policy.workspaces if tenant is None or tenant == w]
    if not allowed:
        return None
    async with pool.acquire() as c, c.transaction():
        if not await c.fetchval("SELECT pg_try_advisory_xact_lock(106,1)"):
            return None
        pick = await c.fetchrow(
            "SELECT * FROM public.investigation_pick($1,$2,$3,$4)",
            allowed,
            executor,
            policy.workers if executor else policy.evaluators,
            policy.tenant_executors if executor else policy.tenant_evaluators,
        )
        if not pick:
            return None
        await scope(c, pick["workspace"])
        return await c.fetchrow(
            """UPDATE investigation_intents SET execution='checking',
            generation=generation+1,checks=checks+1,executor=$5,picked_at=CASE WHEN $5 THEN clock_timestamp() ELSE picked_at END,
            evaluated_at=CASE WHEN $5 THEN evaluated_at ELSE clock_timestamp() END,
            owner=$1,lease_until=clock_timestamp()+$2*interval '1 second',
            next_attempt=clock_timestamp()+$2*interval '1 second',
            reason=CASE WHEN execution='running' THEN 'ambiguous_expiry' END
            WHERE tenant_id=$3 AND id=$4 AND next_attempt<=now()
            AND execution IN ('requested','retry_pending','waiting','checking','running')
            AND (lease_until IS NULL OR lease_until<=now())
            AND (ready_at IS NOT NULL AND admitted_wake=wake AND execution='waiting')=$5
            RETURNING *,now()>=knowledge_deadline AS expired,now()>=queue_deadline AS too_late""",
            uuid4(),
            policy.lease_seconds,
            pick["workspace"],
            pick["job"],
            executor,
        )


async def admit(pool, row, coverage, checkpoint=None):
    async with pool.acquire() as c, c.transaction():
        await scope(c, row["tenant_id"])
        return await c.fetchval(
            """UPDATE investigation_intents SET execution='waiting',owner=NULL,lease_until=NULL,
          ready_at=clock_timestamp(),admitted_wake=$5,checkpoint_digest=$8,context_digest=$6,knowledge=$7,reason='ready',next_attempt=now()
          """
            + FENCE
            + " AND NOT executor AND wake=$5 RETURNING id",
            *keys(row),
            row["wake"],
            coverage.fingerprint,
            coverage.state,
            checkpoint,
        )


FENCE = """ WHERE id=$1 AND tenant_id=$2 AND generation=$3 AND owner=$4
    AND lease_until>clock_timestamp() AND execution IN ('checking','running')"""


def keys(row):
    return row["id"], row["tenant_id"], row["generation"], row["owner"]


async def release(pool, row, state, knowledge, reason, policy):
    delay = random.uniform(0.7, 1) * min(60, policy.scan_seconds * 2 ** min(row["checks"] - 1, 4))
    async with pool.acquire() as c, c.transaction():
        await scope(c, row["tenant_id"])
        return await c.fetchval(
            """UPDATE investigation_intents SET execution=$5,ready_at=NULL,knowledge=$6,reason=$7,
            failures=failures+CASE WHEN $5='retry_pending' THEN 1 ELSE 0 END,
            owner=NULL,lease_until=NULL,
            finished_at=CASE WHEN $5 IN ('failed','cancelled') THEN now() END,
            next_attempt=CASE WHEN wake<>$8 THEN now()
                 WHEN $5='waiting' THEN least(knowledge_deadline,now()+$9*interval '1 second')
                 ELSE least(queue_deadline,now()+$9*interval '1 second') END"""
            + FENCE
            + " RETURNING id",
            *keys(row),
            state,
            knowledge,
            reason,
            row["wake"],
            delay,
        )


async def dispatch(pool, row, coverage, seconds):
    async with pool.acquire() as c, c.transaction():
        await scope(c, row["tenant_id"])
        return await c.fetchrow(
            """UPDATE investigation_intents SET execution='running',
           knowledge=$5,context_digest=$6,activity='[]',observed_at=clock_timestamp(),attempts=attempts+1,
           dispatched_at=coalesce(dispatched_at,now()),
           execution_deadline=coalesce(execution_deadline,now()+$7*interval '1 second')
        """
            + FENCE
            + """ AND execution='checking' AND executor AND admitted_wake=wake AND wake=$8 AND queue_deadline>clock_timestamp()
           RETURNING *, extract(epoch FROM execution_deadline-clock_timestamp())::float8 AS remaining""",
            *keys(row),
            coverage.state,
            coverage.fingerprint,
            seconds,
            row["wake"],
        )


async def renew(pool, row, policy):
    async with pool.acquire() as c, c.transaction():
        await scope(c, row["tenant_id"])
        _, _, proof = await authority(c, row["tenant_id"], row["subject_kind"], row["subject_id"], row["actor_id"])
        if proof != row["authority_digest"]:
            raise Denied
        return await c.fetchval(
            """UPDATE investigation_intents SET lease_until=now()+$5*interval '1 second',
             next_attempt=now()+$5*interval '1 second'"""
            + FENCE
            + " RETURNING id",
            *keys(row),
            policy.lease_seconds,
        )


async def publish(pool, row, result, coverage, policy):
    """The intent, immutable events and artifacts become visible together."""
    run, tenant, _, _ = keys(row)
    if result.run_id != run or result.tenant_id != str(tenant) or result.status != "completed" or not result.report_md:
        raise ValueError("invalid result")
    async with pool.acquire() as c, c.transaction():
        await scope(c, tenant)
        locked = await c.fetchval(
            "SELECT id FROM investigation_intents" + FENCE + " AND execution='running' AND execution_deadline>clock_timestamp() FOR UPDATE",
            *keys(row),
        )
        if not locked:
            return False
        _, _, proof = await authority(c, tenant, row["subject_kind"], row["subject_id"], row["actor_id"])
        if proof != row["authority_digest"]:
            raise Denied
        usage = result.cost_summary
        await c.execute(
            """INSERT INTO investigation_runs
            (id,tenant_id,case_id,status,started_at,completed_at,total_tokens,total_cost_usd,
            iterations,model_used,raw_alert,alert_summary)
            VALUES($1,$2,$3,'completed',$4,now(),$5,$6,$7,$8,$9::jsonb,$10)""",
            run,
            tenant,
            result.case_id,
            row["dispatched_at"],
            usage.get("total_tokens", 0),
            usage.get("total_cost_usd", 0),
            result.iteration,
            ",".join(usage.get("models", []))[:100],
            json.dumps({"id": str(row["subject_id"])} if row["subject_kind"] == "alert" else {}),
            result.alert_summary[:8000],
        )
        events = []
        report_id = None
        for seq, event in enumerate(result.audit_log):
            if event.kind.value == "report":
                report_id = event.id
            events.append(
                (
                    event.id,
                    run,
                    tenant,
                    seq,
                    event.timestamp,
                    event.kind.value,
                    event.agent[:80],
                    event.summary[:8000],
                    json.dumps(event.metadata, default=str),
                    event.input_hash,
                    event.output_hash,
                    int(event.duration_ms),
                )
            )
        await c.executemany(
            """INSERT INTO investigation_events
           (id,run_id,tenant_id,seq,ts,kind,agent,summary,payload,input_hash,output_hash,duration_ms)
           VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,$11,$12)""",
            events,
        )
        for kind in ("report_md", "report_md_fa", "report_html"):
            content = getattr(result, kind)
            if content:
                encoded = content.encode()
                await c.execute(
                    """INSERT INTO investigation_artifacts
                    (id,run_id,event_id,tenant_id,kind,content,sha256,size_bytes)
                    VALUES($1,$2,$3,$4,$5,$6,$7,$8)""",
                    uuid4(),
                    run,
                    report_id,
                    tenant,
                    kind,
                    content,
                    hashlib.sha256(encoded).hexdigest(),
                    len(encoded),
                )
        if (
            policy.reassessment_enabled
            and policy.workspaces.get(tenant) != "drain"
            and not row["parent_id"]
            and coverage.state in ("pending", "unavailable")
        ):
            # One dependent analytical child. Only a later verified root can dispatch it.
            await c.execute(
                """INSERT INTO investigation_intents
                 (tenant_id,subject_kind,subject_id,trigger_kind,revision,actor_id,authority_digest,binding_ids,
                  severity,parent_id,knowledge_deadline,queue_deadline,execution)
                 SELECT tenant_id,subject_kind,subject_id,'reassessment',revision,actor_id,authority_digest,binding_ids,
                    'low',id,now()+$2*interval '1 second',now()+$3*interval '1 second','waiting'
                 FROM investigation_intents WHERE id=$1 ON CONFLICT(parent_id) DO NOTHING""",
                run,
                policy.knowledge_seconds,
                policy.queue_seconds,
            )
        if not await c.fetchval(
            """UPDATE investigation_intents SET execution='completed',finished_at=clock_timestamp(),
            owner=NULL,lease_until=NULL,reason=NULL"""
            + FENCE
            + " AND execution_deadline>clock_timestamp() RETURNING id",
            *keys(row),
        ):
            raise TimeoutError
    return True


async def cancel(pool, tenant, run, actor=None):
    async with pool.acquire() as c, c.transaction():
        await scope(c, tenant)
        if actor and not await c.fetchval(
            """SELECT 1 FROM investigation_members m
            JOIN tenants t ON t.id=m.tenant_id
            WHERE m.tenant_id=$1 AND m.user_id=$2 AND t.is_active""",
            tenant,
            actor,
        ):
            return None
        return await c.fetchval(
            """UPDATE investigation_intents SET execution='cancelled',reason='requested',
           finished_at=now(),owner=NULL,lease_until=NULL,generation=generation+1
           WHERE tenant_id=$1 AND id=$2 AND execution NOT IN ('completed','cancelled','failed') RETURNING id""",
            tenant,
            run,
        )


async def append_activity(pool, row, event):
    async with pool.acquire() as c, c.transaction():
        await scope(c, row["tenant_id"])
        return await c.fetchval(
            """UPDATE investigation_intents SET activity=
          (CASE WHEN jsonb_array_length(activity)>=64 THEN activity-0 ELSE activity END)
          || jsonb_build_array($5::jsonb || jsonb_build_object('sequence',coalesce((activity->-1->>'sequence')::int,0)+1))
          """
            + FENCE
            + " AND execution='running' AND subject_id=$6 RETURNING id",
            *keys(row),
            event.model_dump_json(),
            row["subject_id"],
        )
