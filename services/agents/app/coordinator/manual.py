"""Authenticated request adapter. No reusable authorization material is persisted."""

import asyncio
import hmac
import json
import os
import time
from uuid import UUID

from fastapi import HTTPException

from app.core.investigation_activity import InvestigationActivity
from app.integrations.tkg.recon import verify_grant
from app.investigator import ledger
from app.privacy.tenant import resolve_request_tenant

from .intents import Denied, Policy, Pressure, enqueue, scope
from .queue import cancel


def signed_actor(request, tenant, kind, subject):
    try:
        actor, nonce, mode, issued, signature = request.headers["X-Investigation-Approval"].split("/")
        actor, nonce = UUID(actor), UUID(nonce)
        key = os.environ["AISOC_AGENTS_TENANT_SIGNING_KEY"].encode()
        message = f"investigation-v1/{tenant}/{kind}/{subject}/{actor}/{nonce}/{mode}/{issued}"
        if (
            len(key) >= 32
            and mode in ("wait", "immediate")
            and abs(time.time() - int(issued)) <= 90
            and resolve_request_tenant(request) == str(tenant)
            and hmac.compare_digest(signature, hmac.digest(key, message.encode(), "sha256").hex())
        ):
            return actor, nonce, mode == "immediate"
    except (KeyError, ValueError, TypeError):
        pass
    raise HTTPException(403, "Invalid investigation approval")


async def database():
    pool = await ledger.coordinator_pool()
    if pool is None:
        raise HTTPException(503, "Investigation storage unavailable")
    return pool


async def launch(request, workspace, kind, subject):
    policy = Policy().effective(workspace)
    if not policy.coordinator_enabled:
        if request.headers.get("X-Investigation-Approval"):
            raise HTTPException(503, "Coordinator disabled")
        return None
    pair = verify_grant(request.headers.get("X-AiSOC-TKG-Grant"), workspace, subject, case=kind == "case")
    if not pair:
        raise HTTPException(403, "Verified workspace approval required")
    tenant, resource = pair
    actor, revision, immediate = signed_actor(request, tenant, kind, resource)
    pool = await database()
    try:
        async with pool.acquire() as c, c.transaction():
            run = await enqueue(c, policy, tenant, kind, resource, revision, actor=actor, immediate=immediate)
            return str(run)
    except Denied as exc:
        raise HTTPException(404, "Subject unavailable") from exc
    except Pressure as exc:
        raise HTTPException(429, "Investigation queue full") from exc


async def get(request, run_id):
    if not Policy().coordinator_enabled:
        return None
    try:
        tenant = UUID(resolve_request_tenant(request) or "")
        run = UUID(run_id)
    except (ValueError, TypeError):
        return None
    pool = await database()
    async with pool.acquire() as c, c.transaction():
        await scope(c, tenant)
        row = await c.fetchrow(
            """SELECT subject_id,subject_kind,execution,knowledge,created_at,finished_at,
            parent_id,reason,generation,activity,ready_at IS NOT NULL AND admitted_wake=wake AS admitted,
            (SELECT id FROM investigation_intents c WHERE c.tenant_id=i.tenant_id AND c.parent_id=i.id) AS child,
            (SELECT execution FROM investigation_intents c WHERE c.tenant_id=i.tenant_id AND c.parent_id=i.id) AS child_status
            FROM investigation_intents i WHERE tenant_id=$1 AND id=$2""",
            tenant,
            run,
        )
        if not row:
            return None
        status = row["execution"]
        if status not in ("completed", "cancelled", "failed"):
            status = "running"
        result = {
            "run_id": run_id,
            "case_id": str(row["subject_id"]),
            "status": status,
            "_tenant_owner": str(tenant),
            "started_at": row["created_at"].isoformat(),
            "completed_at": row["finished_at"].isoformat() if row["finished_at"] else None,
            "knowledge": row["knowledge"],
            "activity": [InvestigationActivity.model_validate(e).model_dump(mode="json") for e in json.loads(row["activity"])],
            "generation": row["generation"],
            "reassessment_id": str(row["child"]) if row["child"] else None,
            "reassessment_status": row["child_status"],
            "stage": "ready" if row["execution"] == "waiting" and row["admitted"] else row["execution"],
            "audit_log": [],
            "error": row["reason"] if status == "failed" else None,
            "parent_id": str(row["parent_id"]) if row["parent_id"] else None,
        }
        if status == "completed":
            result["stage"] = "done"
            presentation = json.loads(
                await c.fetchval(
                    """SELECT payload FROM investigation_events
                WHERE tenant_id=$1 AND run_id=$2 AND agent='Coordinator' AND kind='tool_call'
                ORDER BY seq DESC LIMIT 1""",
                    tenant,
                    run,
                )
                or "{}"
            )
            result.update(actions=presentation.get("actions", []), recommendations=presentation.get("recommendations", []))
            result["case_id"] = await c.fetchval("SELECT case_id FROM investigation_runs WHERE tenant_id=$1 AND id=$2", tenant, run)
            artifacts = await c.fetch(
                """SELECT kind,content FROM investigation_artifacts WHERE tenant_id=$1
                  AND run_id=$2 AND kind IN ('report_md','report_md_fa','report_html') ORDER BY created_at""",
                tenant,
                run,
            )
            result.update({a["kind"]: a["content"] for a in artifacts})
            result["audit_log"] = [
                dict(e)
                for e in await c.fetch(
                    """SELECT seq,kind,agent,duration_ms FROM investigation_events
                  WHERE tenant_id=$1 AND run_id=$2 ORDER BY seq LIMIT 256""",
                    tenant,
                    run,
                )
            ]
        if row["subject_kind"] == "alert":
            result.update(
                id=run_id,
                alertId=str(row["subject_id"]),
                caseId=result["case_id"] if result["case_id"] != str(row["subject_id"]) else None,
                findings=result.get("report_md"),
                startedAt=result["started_at"],
                completedAt=result["completed_at"],
            )
    if row["execution"] == "running":
        from app.api import investigation_run_store as cache

        try:
            async with asyncio.timeout(1):
                progress = await cache.get_run(cache.progress_key(run_id, row["generation"]))
            if progress and progress.get("_tenant_owner") == str(tenant) and progress.get("generation") == row["generation"]:
                if progress.get("stage") not in (None, "queued"):
                    result["stage"] = progress["stage"]
        except TimeoutError:
            pass
    return result


async def cancel_requested(request, run):
    try:
        tenant = UUID(resolve_request_tenant(request) or "")
        ident = UUID(run)
    except ValueError as exc:
        raise HTTPException(404, "Run unavailable") from exc
    if not Policy().effective(tenant, existing=True).coordinator_enabled:
        raise HTTPException(404, "Coordinator disabled")
    actor, _, _ = signed_actor(request, tenant, "cancel", ident)
    if not await cancel(await database(), tenant, ident, actor):
        raise HTTPException(404, "Active run unavailable")
    return {"run_id": run, "status": "cancelled"}
