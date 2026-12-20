"""One durable intake for trusted subjects. Callers own the transaction."""

import hashlib
import json
from contextvars import ContextVar
from typing import Literal
from uuid import UUID

from prometheus_client import Counter
from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.funnel.stages import passes_investigation_gate

admissions = Counter("aisoc_intent_admission", "Intent admission decisions", ["decision"])
partial_history = ContextVar("partial_history", default=False)


class Policy(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AISOC_INVESTIGATION_", env_ignore_empty=True)
    workspaces: dict[UUID, Literal["coordinate", "gate", "reassess", "drain"]] = {}
    evaluators: int = Field(2, ge=1, le=8)
    tenant_evaluators: int = Field(1, ge=1, le=8)
    tenant_executors: int = Field(1, ge=1, le=4)

    def effective(self, tenant, *, existing=False):
        try:
            mode = self.workspaces.get(UUID(str(tenant)))
        except ValueError:
            mode = None
        enabled = self.coordinator_enabled and bool(mode) and (mode != "drain" or existing)
        gate = enabled and self.knowledge_gate_enabled and mode in ("gate", "reassess", "drain")
        return self.model_copy(
            update={
                "coordinator_enabled": enabled,
                "knowledge_gate_enabled": gate,
                "reassessment_enabled": gate and self.reassessment_enabled and mode in ("reassess", "drain"),
            }
        )

    coordinator_enabled: bool = False
    knowledge_gate_enabled: bool = False
    reassessment_enabled: bool = False
    workers: int = Field(2, ge=1, le=4)
    lease_seconds: int = Field(60, ge=15, le=300)
    heartbeat_seconds: int = Field(15, ge=2, le=60)
    scan_seconds: int = Field(5, ge=1, le=60)
    readiness_seconds: int = Field(8, ge=1, le=15)
    knowledge_seconds: int = Field(120, ge=1, le=900)
    queue_seconds: int = Field(600, ge=30, le=3600)
    attempt_limit: int = Field(2, ge=1, le=4)
    tenant_limit: int = Field(500, ge=1, le=5000)
    reassessment_seconds: int = Field(180, ge=15, le=360)

    @model_validator(mode="after")
    def check_policy(self):
        if self.reassessment_enabled and not self.knowledge_gate_enabled:
            raise ValueError("reassessment requires knowledge gating")
        if self.knowledge_gate_enabled and not self.coordinator_enabled:
            raise ValueError("gating requires coordinator")
        if self.heartbeat_seconds * 2 >= self.lease_seconds or self.readiness_seconds >= self.lease_seconds:
            raise ValueError("lease too short")
        if self.queue_seconds <= self.knowledge_seconds:
            raise ValueError("queue must outlive knowledge wait")
        return self


class Denied(Exception):
    pass


class Pressure(Exception):
    pass


async def scope(conn, tenant):
    await conn.execute("SELECT set_config('app.current_tenant_id',$1,true),set_config('app.tenant_id',$1,true)", str(tenant))


def digest(values):
    return hashlib.sha256(json.dumps(values, default=str, sort_keys=True).encode()).hexdigest()


async def authority(conn, tenant, kind, subject, actor):
    if not await conn.fetchval("SELECT is_active FROM tenants WHERE id=$1", tenant):
        raise Denied
    person = None
    if actor:
        person = await conn.fetchrow(
            """SELECT m.role,m.id,m.membership,
                ARRAY(SELECT p.name FROM user_roles ur JOIN roles r ON r.id=ur.role_id
                JOIN role_permissions rp ON rp.role_id=r.id JOIN permissions p ON p.id=rp.permission_id
                WHERE ur.user_id=m.user_id AND r.tenant_id=$1 ORDER BY p.name) AS permissions
            FROM investigation_members m WHERE m.tenant_id=$1 AND m.user_id=$2""",
            tenant,
            actor,
        )
        if not person:
            raise Denied
    if kind == "alert":
        record = await conn.fetchrow(
            """SELECT a.title,a.severity,a.connector_id,c.id AS case_id,a.status,a.disposition
            FROM alerts a LEFT JOIN investigation_cases c ON c.tenant_id=a.tenant_id AND c.id=a.case_id
            WHERE a.tenant_id=$1 AND a.id=$2""",
            tenant,
            subject,
        )
    else:
        record = await conn.fetchrow(
            """SELECT title,severity,status,alert_ids FROM investigation_cases
           WHERE tenant_id=$1 AND id=$2""",
            tenant,
            subject,
        )
    if not record:
        raise Denied
    ids = await conn.fetch(
        """SELECT id,kb_id,source_id,instance,source_instance,tkg_tenant,connector_id,source_system FROM workspace_tkg_bindings
        WHERE tenant_id=$1 AND enabled ORDER BY id LIMIT 65""",
        tenant,
    )
    if len(ids) > 64:
        raise Denied
    bindings = [r["id"] for r in ids]
    # Changes to membership, role, connector or the authorized KB set revoke queued work.
    return (
        record,
        bindings,
        digest([tenant, kind, subject, actor, list(person) if person else None, record.get("connector_id"), [list(r) for r in ids]]),
    )


async def enqueue(conn, policy, tenant, kind, subject, revision, *, actor=None, immediate=False, parent=None):
    await scope(conn, tenant)
    await conn.execute("SELECT pg_advisory_xact_lock(hashtextextended($1,106))", str(tenant))
    record, bindings, proof = await authority(conn, tenant, kind, subject, actor)
    trigger = "reassessment" if parent else ("manual" if actor else "automatic")
    previous = await conn.fetchval(
        """SELECT id FROM investigation_intents WHERE tenant_id=$1
       AND subject_kind=$2 AND subject_id=$3 AND trigger_kind=$4 AND revision=$5
       AND (authority_digest=$6 OR trigger_kind='automatic')""",
        tenant,
        kind,
        subject,
        trigger,
        revision,
        proof,
    )
    if previous:
        admissions.labels("duplicate").inc()
        return previous
    size = await conn.fetchval(
        """SELECT count(*) FROM investigation_intents WHERE tenant_id=$1
        AND execution IN ('requested','checking','running','waiting','retry_pending')""",
        tenant,
    )
    if size >= policy.tenant_limit:
        admissions.labels("pressure").inc()
        raise Pressure
    severity = str(record["severity"] or "medium").lower()
    wait = policy.knowledge_seconds
    if severity == "high":
        wait = max(1, wait // 2)
    if immediate or severity == "critical":
        wait = 0
    if parent:
        wait = policy.knowledge_seconds
    return await conn.fetchval(
        """INSERT INTO investigation_intents
       (tenant_id,subject_kind,subject_id,trigger_kind,revision,actor_id,authority_digest,binding_ids,
        severity,knowledge_deadline,queue_deadline,parent_id)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,now()+$10*interval '1 second',
              now()+$11*interval '1 second',$12) RETURNING id""",
        tenant,
        kind,
        subject,
        trigger,
        revision,
        actor,
        proof,
        bindings,
        severity,
        wait,
        policy.queue_seconds,
        parent,
    )


async def from_verdict(conn, tenant, run_id, alert_id, policy):
    """Also usable for a single explicitly reviewed missing handoff. No history scan."""
    policy = policy.effective(tenant)
    if not policy.coordinator_enabled:
        return None
    await scope(conn, tenant)
    row = await conn.fetchrow(
        """SELECT e.id,e.payload,a.severity,a.status,a.disposition
      FROM investigation_events e JOIN investigation_runs r ON r.id=e.run_id AND r.tenant_id=e.tenant_id
      JOIN alerts a ON a.tenant_id=r.tenant_id AND a.id=$3 AND r.case_id::text=a.id::text
      WHERE e.tenant_id=$1 AND r.id=$2 AND r.status='completed' AND e.seq=1
      AND e.kind='triage_verdict' AND r.model_used LIKE 'kafka:auto_triage:%'""",
        tenant,
        run_id,
        alert_id,
    )
    if not row:
        raise Denied
    event = json.loads(row["payload"])
    if (
        event.get("decision_source") not in ("llm", "deterministic")
        or event.get("auto_closed")
        or event["verdict"] != row["disposition"]
        or row["status"] in ("closed", "resolved")
        or not passes_investigation_gate(disposition=event["verdict"], severity=row["severity"], confidence=event["confidence"])
    ):
        return None
    return await enqueue(conn, policy, tenant, "alert", alert_id, row["id"])
