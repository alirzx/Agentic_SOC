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
from .worker import DeliveryError, request_json, validate_preview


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
        SELECT b.*,d.id AS delivery,d.payload,d.payload_hash,d.alert_row_id,d.receipt_id,d.updated_at AS last_change
        FROM workspace_tkg_bindings b JOIN tkg_alert_deliveries d
          ON (d.tenant_id,d.binding_id,d.kb_id,d.source_id)=(b.tenant_id,b.id,b.kb_id,b.source_id)
        WHERE b.tenant_id=$1 AND b.id=$2 AND d.id=$3 AND b.enabled
          AND d.state='quarantined' AND d.error_code='http_500'""", workspace, binding_id, delivery)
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
            WHERE tenant_id=$1 AND binding_id=$2 AND id=$3 AND state='quarantined' AND error_code='http_500'
              AND payload_hash=$6 AND updated_at=$7 AND receipt_id IS NOT DISTINCT FROM $8::uuid
              AND kb_id=$9 AND source_id=$10""",
            workspace, binding_id, delivery, state, receipt, row["payload_hash"], row["last_change"], row["receipt_id"], binding.kb_id, binding.source_id)
        if result != "UPDATE 1":
            return "conflicting"
        await conn.execute("""
            INSERT INTO tkg_delivery_recovery_audit
            (operation_id,tenant_id,binding_id,delivery_id,evidence_ref,previous_error,action)
            VALUES($1,$2,$3,$4,$5,'http_500',$6)""", uuid4(), workspace, binding_id, delivery, evidence, state)
    return "recovered"


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=UUID, required=True)
    parser.add_argument("--binding", type=UUID, required=True)
    parser.add_argument("--delivery", type=UUID, action="append", required=True)
    parser.add_argument("--verified-preview-incident", help="Operator incident reference verifying the selected historical errors")
    parser.add_argument("--apply", action="store_true")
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
