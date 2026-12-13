"""Minimum current Alert roots. Derived Case revisions and embeddings are optional."""

import asyncio
import json
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

import httpx

from app.integrations.tkg.binding import Binding, BindingError, tls_context
from app.integrations.tkg.recon import SCOPED_SEEDS
from app.integrations.tkg.tools import Limits, ReadError, Session

from .intents import Denied, authority, digest, scope


@dataclass(frozen=True)
class Coverage:
    state: str
    fingerprint: str | None = None
    roots: tuple = ()
    semantic: tuple = ()


async def subjects(conn, row):
    tenant, subject = row["tenant_id"], row["subject_id"]
    await scope(conn, tenant)
    record, ids, proof = await authority(conn, tenant, row["subject_kind"], subject, row["actor_id"])
    if proof != row["authority_digest"]:
        raise Denied
    if row["actor_id"] is None:
        if record["status"] in ("resolved", "closed") or not await conn.fetchval(
            """SELECT EXISTS(SELECT 1 FROM investigation_events e JOIN investigation_runs r
              ON r.id=e.run_id AND r.tenant_id=e.tenant_id
              WHERE e.tenant_id=$1 AND e.id=$2 AND e.kind='triage_verdict'
              AND r.case_id::text=$3 AND e.payload->>'verdict'=$4)""",
            tenant,
            row["revision"],
            str(subject),
            record["disposition"],
        ):
            raise Denied
    if row["subject_kind"] == "case":
        members = await conn.fetch(SCOPED_SEEDS, tenant, subject, min(2, Limits().max_case_seeds))
        seeds = [m["id"] for m in members if m["id"]]
        if row["execution"] == "checking":
            from .queue import FENCE, keys

            # Register before reading deliveries. A concurrent signal either
            # becomes visible below or increments wake after this transaction.
            if not await conn.fetchval("UPDATE investigation_intents SET case_roots=$5" + FENCE + " RETURNING id", *keys(row), seeds):
                raise Denied
    else:
        seeds = [subject]
    # Do not place the full connector payload or a user's arbitrary request in the queue.
    alerts = await conn.fetch(
        """SELECT id,title,severity,connector_id,connector_type,
        CASE WHEN octet_length(llm_payload::text)<=65536 THEN llm_payload END AS llm_payload
        FROM alerts WHERE tenant_id=$1 AND id=ANY($2::uuid[]) ORDER BY id""",
        tenant,
        seeds,
    )

    def project(alert):
        payload = json.loads(alert["llm_payload"] or "{}")
        return {
            "id": str(alert["id"]),
            "title": alert["title"],
            "severity": alert["severity"],
            "connector_id": str(alert["connector_id"]) if alert["connector_id"] else None,
            "connector_type": alert["connector_type"],
            "llm_payload": payload,
        }

    raw = project(alerts[0]) if row["subject_kind"] == "alert" else {"linked_alerts": [project(a) for a in alerts]}
    if record.get("case_id"):
        raw["case_id"] = str(record["case_id"])
    bindings = await conn.fetch(
        """SELECT b.*,a.id AS alert_id,d.receipt_id,d.state FROM alerts a
      JOIN workspace_tkg_bindings b ON b.tenant_id=a.tenant_id AND b.connector_id=a.connector_id
      LEFT JOIN tkg_alert_deliveries d ON d.tenant_id=b.tenant_id AND d.binding_id=b.id
        AND d.kb_id=b.kb_id AND d.source_id=b.source_id AND d.alert_row_id=a.id
      WHERE a.tenant_id=$1 AND a.id=ANY($2::uuid[]) AND b.enabled AND b.source_system='splunk'
      ORDER BY a.id,b.id LIMIT 5""",
        tenant,
        seeds,
    )
    return record["title"], raw, bindings


def validate(doc, b, receipt):
    if (
        doc.get("schema_version") != "soorin.alert-readiness.v1"
        or doc.get("knowledge_base_id") != str(b.kb_id)
        or doc.get("source_id") != str(b.source_id)
        or doc.get("receipt_id") != str(receipt)
        or doc.get("tenant_id") != b.tkg_tenant
    ):
        raise Denied
    status = doc.get("status")
    if status in ("ambiguous", "superseded", "quarantined"):
        return status, None
    if status != "ready":
        return "pending" if status in ("pending", "incomplete", "recoverable") else "unavailable", None
    version = doc.get("document_version")
    if (
        type(version) is not int
        or version < 1
        or doc.get("graph_ready") is not True
        or datetime.fromisoformat(doc["observed_at"]).tzinfo is None
    ):
        return "unavailable", None
    return "ready", (b.id, receipt, version, UUID(doc["root_id"]))


async def observe(pool, row, bindings, settings):
    if not settings.knowledge_gate_enabled:
        return Coverage("not_required")
    if not bindings:
        return Coverage("unrouted")
    if len(bindings) > 4 or len({b["alert_id"] for b in bindings}) != len(bindings):
        return Coverage("ambiguous")
    tenant = row["tenant_id"]
    roots = []
    semantic = []
    try:
        async with (
            asyncio.timeout(settings.readiness_seconds),
            httpx.AsyncClient(trust_env=False, verify=tls_context(), timeout=settings.readiness_seconds) as http,
        ):
            session = Session(pool, http, tenant, row["subject_id"], None, [], Limits())
            for item in bindings:
                if item["state"] == "quarantined":
                    return Coverage("quarantined")
                if item["state"] != "bound" or not item["receipt_id"]:
                    return Coverage("pending")
                b = Binding.from_row(item, tenant)
                doc = await session.post(
                    b,
                    "knowledge/readiness",
                    {
                        "tenant_id": b.tkg_tenant,
                        "source_system": b.source_system,
                        "source_instance": b.source_instance,
                        "source_id": str(b.source_id),
                        "receipt_id": str(item["receipt_id"]),
                        "alert_id": str(item["alert_id"]),
                    },
                )
                status, root = validate(doc, b, item["receipt_id"])
                if status != "ready":
                    return Coverage(status)
                roots.append(root)
                semantic.append(doc.get("semantic_index_ready") is True)
    except BindingError as exc:
        raise Denied from exc
    except ReadError as exc:
        if str(exc) in ("binding_disabled", "http_401", "http_403", "http_404", "transport_budget"):
            raise Denied from exc
        return Coverage("unavailable")
    except (TimeoutError, httpx.TransportError, ValueError, TypeError, KeyError, OSError):
        return Coverage("unavailable")
    return Coverage("ready", digest(roots), tuple(roots), tuple(semantic))


def decide(coverage, expired, followup):
    if coverage.state in ("unauthorized", "ambiguous", "superseded"):
        return "failed"
    if coverage.state == "ready" or (coverage.state == "not_required" and not followup):
        return "running"
    if followup:
        return "cancelled" if expired else "waiting"
    return "running" if expired or coverage.state in ("quarantined", "unrouted") else "waiting"
