"""Operator-only recovery of individually verified, quarantined alert deliveries."""

import argparse
import asyncio
import hashlib
import json
import os
import re
from uuid import UUID, uuid4

import asyncpg
import httpx

from .binding import Binding, BindingError, tls_context
from .projection import PROFILE
from .worker import DeliveryError, receipt_state, request_json, validate_preview


def recovery_action(lookup, local_receipt):
    if not isinstance(lookup, dict):
        return None
    if lookup == {"state": "absent"} and local_receipt is None:
        return "retry_scheduled", None
    if lookup.get("state") == "accepted":
        try:
            receipt = UUID(str(lookup.get("receipt_id")))
        except ValueError:
            return None
        if local_receipt is None or receipt == local_receipt:
            return "pending_materialization", receipt
    return None


async def recover(conn, http, workspace, binding_id, delivery, *, apply, evidence):
    # No lock spans HTTP. Recheck the frozen identity and full binding on apply.
    row = await conn.fetchrow("""
        SELECT b.*,d.id AS delivery,d.payload,d.payload_hash,d.alert_row_id,d.receipt_id,d.updated_at AS last_change,
               d.error_code,d.producer_projection_version,d.profile
        FROM workspace_tkg_bindings b JOIN tkg_alert_deliveries d
          ON (d.tenant_id,d.binding_id,d.kb_id,d.source_id)=(b.tenant_id,b.id,b.kb_id,b.source_id)
        WHERE b.tenant_id=$1 AND b.id=$2 AND d.id=$3 AND b.enabled
          AND d.state='quarantined' AND d.error_code IN
              ('http_500','materialization_quarantined','materialization_terminal_failure')""", workspace, binding_id, delivery)
    if row is None:
        return "skipped"
    if not row["payload"] or hashlib.sha256(row["payload"]).hexdigest() != row["payload_hash"]:
        return "conflicting"
    binding = Binding.from_row(row, workspace)
    url = f"{binding.origin()}/api/v1/sources/{binding.source_id}/soc/preview"
    token = binding.credential("ingest")
    preview = await request_json(http, "POST", url, token, row["payload"], receipt_lookup=True)
    validate_preview(preview, binding, row["alert_row_id"])
    action = recovery_action(preview.get("receipt_lookup"), row["receipt_id"])
    if action is None:
        return "conflicting"
    previous_error = row["error_code"]
    if previous_error != "http_500":
        # A failed receipt is eligible only after the receiver proves that
        # this exact historical revision has recovered. Never submit it again.
        lookup = preview["receipt_lookup"]
        version = lookup.get("current_bound_document_version")
        checksum = lookup.get("content_checksum")
        if (row["receipt_id"] is None or action[1] != row["receipt_id"]
                or row["producer_projection_version"] not in (1, 2, 3)
                or row["profile"] != PROFILE
                or preview.get("knowledge_base_id") != str(binding.kb_id)
                or preview.get("source_id") != str(binding.source_id)
                or type(version) is not int or version < 1
                or not isinstance(checksum, str) or not re.fullmatch("[0-9a-f]{64}", checksum)
                or preview["canonical_event"].get("content_checksum") != checksum):
            return "conflicting"
    if not apply:
        return "eligible"
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", evidence or ""):
        raise ValueError("verified incident reference required")
    state, receipt = action
    async with conn.transaction():
        live = await conn.fetchrow("""
            SELECT * FROM workspace_tkg_bindings WHERE tenant_id=$1 AND id=$2 FOR SHARE
        """, workspace, binding_id)
        if live is None:
            return "conflicting"
        current = Binding.from_row(live, workspace)
        if current != binding or current.origin() != binding.origin() or current.credential("ingest") != token:
            return "conflicting"
        result = await conn.execute("""
            UPDATE tkg_alert_deliveries SET state=$4,receipt_id=$5,normalizer_deferrals=attempts,
                error_code=NULL,next_attempt=now(),reconcile_after=now(),updated_at=now(),
                receipt_accepted_at=CASE WHEN $5::uuid IS NULL THEN receipt_accepted_at ELSE COALESCE(receipt_accepted_at,now()) END
            WHERE tenant_id=$1 AND binding_id=$2 AND id=$3 AND state='quarantined' AND error_code=$11
              AND payload_hash=$6 AND updated_at=$7 AND receipt_id IS NOT DISTINCT FROM $8::uuid
              AND kb_id=$9 AND source_id=$10 AND producer_projection_version IS NOT DISTINCT FROM $12::smallint
              AND alert_row_id=$13 AND payload=$14 AND profile=$15""",
            workspace, binding_id, delivery, state, receipt, row["payload_hash"], row["last_change"], row["receipt_id"], binding.kb_id, binding.source_id,
            previous_error, row["producer_projection_version"], row["alert_row_id"], row["payload"], row["profile"])
        if result != "UPDATE 1":
            return "conflicting"
        await conn.execute("""
            INSERT INTO tkg_delivery_recovery_audit
            (operation_id,tenant_id,binding_id,delivery_id,evidence_ref,previous_error,action)
            VALUES($1,$2,$3,$4,$5,$7,$6)""", uuid4(), workspace, binding_id, delivery, evidence, state, previous_error)
    return "recovered"


async def diagnose(conn, http, workspace, binding_id, delivery):
    """Read-only correlation for an explicitly selected delivery."""
    row = await conn.fetchrow("""
        SELECT b.*,d.alert_row_id,d.state,d.error_code,d.payload,d.payload_hash,
               d.producer_projection_version,d.receipt_id
          FROM workspace_tkg_bindings b JOIN tkg_alert_deliveries d
            ON (d.tenant_id,d.binding_id,d.kb_id,d.source_id)=(b.tenant_id,b.id,b.kb_id,b.source_id)
         WHERE b.tenant_id=$1 AND b.id=$2 AND d.id=$3
    """, workspace, binding_id, delivery)
    report = {"delivery": str(delivery)}
    if row is None:
        return {**report, "outcome": "not_found_in_scope"}
    report |= {
        "alert_row_id": str(row["alert_row_id"]), "state": row["state"], "last_error": row["error_code"],
        "producer_projection_version": row["producer_projection_version"], "payload_hash": row["payload_hash"],
        "receipt_id": str(row["receipt_id"]) if row["receipt_id"] else None,
    }
    payload = row["payload"]
    if not payload:
        return {**report, "outcome": "no_frozen_payload"}
    if hashlib.sha256(payload).hexdigest() != row["payload_hash"]:
        return {**report, "outcome": "payload_hash_mismatch"}
    try:
        binding = Binding.from_row(row, workspace)
        base = f"{binding.origin()}/api/v1"
        if row["receipt_id"]:
            receipt_id = row["receipt_id"]
        else:
            preview = await request_json(http, "POST", f"{base}/sources/{binding.source_id}/soc/preview",
                                         binding.credential("ingest"), payload, receipt_lookup=True)
            validate_preview(preview, binding, row["alert_row_id"])
            event = preview["canonical_event"]
            key = [event[k] for k in ("tenant_id", "source_system", "source_instance", "source_record_id", "event_type")]
            report["source_key_hash"] = hashlib.sha256(
                json.dumps(key, separators=(",", ":"), ensure_ascii=False).encode()
            ).hexdigest()
            lookup = preview.get("receipt_lookup")
            if lookup == {"state": "absent"}:
                return {**report, "outcome": "no_current_receipt"}
            action = recovery_action(lookup, None)
            if action is None or action[1] is None:
                return {**report, "outcome": "receipt_conflict_or_lookup_unavailable"}
            receipt_id = action[1]
        status = await request_json(http, "GET", f"{base}/kbs/{binding.kb_id}/knowledge/receipts/{receipt_id}/status",
                                    binding.credential("diagnostics"))
        if status.get("receipt_id") != str(receipt_id) or status.get("source_id") != str(binding.source_id):
            return {**report, "outcome": "receipt_identity_mismatch"}
        processing = status.get("delivery_state")
        reported = status.get("status")
        if not isinstance(reported, str) or (processing is not None and not isinstance(processing, str)):
            raise DeliveryError("invalid_receipt_status")
        receipt_state(reported, processing)
        job_id = status.get("job_id")
        return {**report, "receipt_id": str(receipt_id), "outcome": "receipt_confirmed",
                "tkg_status": reported, "delivery_state": processing,
                "job_id": job_id if type(job_id) is int else None}
    except DeliveryError as exc:
        return {**report, "outcome": "remote_validation_or_lookup_failed", "failure_class": exc.code}
    except BindingError:
        return {**report, "outcome": "binding_unavailable"}


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=UUID, required=True)
    parser.add_argument("--binding", type=UUID, required=True)
    parser.add_argument("--delivery", type=UUID, action="append", required=True)
    parser.add_argument("--verified-preview-incident", help="Operator incident reference verifying the selected historical errors")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true")
    mode.add_argument("--diagnose", action="store_true", help="Read-only delivery and receipt correlation")
    args = parser.parse_args()
    if not 1 <= len(args.delivery) <= 50 or len(set(args.delivery)) != len(args.delivery):
        parser.error("select 1 to 50 distinct delivery IDs")
    if args.apply and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", args.verified_preview_incident or ""):
        parser.error("--apply requires --verified-preview-incident")
    conn = await asyncpg.connect(os.environ["DATABASE_URL"].replace("postgresql+asyncpg://", "postgresql://"), timeout=10, command_timeout=15)
    counts = dict.fromkeys(("eligible", "recovered", "skipped", "conflicting", "failed"), 0)
    try:
        await conn.execute("SELECT set_config('app.current_tenant_id',$1,false)", str(args.workspace))
        async with httpx.AsyncClient(trust_env=False, verify=tls_context(), timeout=15) as http:
            if args.diagnose:
                reports = [await diagnose(conn, http, args.workspace, args.binding, delivery) for delivery in args.delivery]
                print(json.dumps(reports))
                return
            for delivery in args.delivery:
                try:
                    outcome = await recover(conn, http, args.workspace, args.binding, delivery,
                                            apply=args.apply, evidence=args.verified_preview_incident)
                except (DeliveryError, BindingError, asyncpg.PostgresError, OSError, TimeoutError):
                    outcome = "failed"
                counts[outcome] += 1
    finally:
        await conn.close(timeout=5)
    print(json.dumps({"dry_run": not args.apply, **counts}))
    if counts["failed"] or counts["conflicting"]:
        raise SystemExit(1)


if __name__ == "__main__":
    asyncio.run(main())
