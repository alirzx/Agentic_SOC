"""Versioned derived SOC records carried by the existing curated TKG routes."""

import json
from uuid import UUID

from app.services.tkg_evaluation.sender import RecordError

TABLE = "tkg_knowledge_deliveries"
PROFILES = {
    "triage_decision": ("agentic-soc.triage-result.v1", "triage_decision"),
    "case_record": ("agentic-soc.case-record.v1", "soc_case"),
}

CLAIM = """
SELECT d.id AS delivery,d.record_kind,d.record_id,d.part,d.snapshot,d.payload,d.attempts,d.normalizer_deferrals,b.*
FROM tkg_knowledge_deliveries d JOIN workspace_tkg_bindings b
 ON (d.tenant_id,d.binding_id)=(b.tenant_id,b.id)
WHERE b.enabled AND b.derived_knowledge
 AND EXISTS(SELECT 1 FROM tenants t WHERE t.id=b.tenant_id AND t.is_active)
 AND (b.connector_id IS NULL OR EXISTS(SELECT 1 FROM connectors c WHERE c.tenant_id=b.tenant_id AND c.id=b.connector_id AND c.is_enabled))
 AND d.state IN ('not_submitted','retry_scheduled','submitting')
 AND (b.normalizer_retry_after IS NULL OR b.normalizer_retry_after <= now())
 AND d.next_attempt <= now()
 AND NOT EXISTS (
   SELECT 1 FROM unnest(d.required_alert_ids) as required(alert_id)
   WHERE NOT EXISTS (
      SELECT 1 FROM tkg_alert_deliveries alert
      WHERE alert.tenant_id=d.tenant_id AND alert.binding_id=d.binding_id
        AND alert.alert_row_id=required.alert_id AND alert.state='bound'
   )
 )
 AND NOT EXISTS (
   SELECT 1 FROM tkg_knowledge_deliveries previous
   WHERE (previous.tenant_id,previous.binding_id,previous.record_kind,previous.record_id)
       = (d.tenant_id,d.binding_id,d.record_kind,d.record_id)
     AND previous.observed_at < d.observed_at AND previous.state <> 'bound'
     AND NOT (previous.state='quarantined' AND previous.receipt_id IS NULL
              AND previous.error_code IS NOT DISTINCT FROM 'case_member_limit_exceeded')
 )
ORDER BY d.next_attempt,d.observed_at,d.part,d.id LIMIT 1 FOR UPDATE OF d SKIP LOCKED
"""


def source_identity(row):
    kind = row["record_kind"]
    profile, event_type = PROFILES[kind]
    record_id = str(UUID(str(row["record_id"])))
    source_record_id = record_id if kind == "triage_decision" else f"{record_id}:{row['part']}"
    return profile, event_type, source_record_id


def freeze(row):
    profile, _, _ = source_identity(row)
    record = row["snapshot"]
    if isinstance(record, str):
        record = json.loads(record)
    if not isinstance(record, dict):
        raise RecordError("invalid_derived_snapshot")
    payload = json.dumps({"profile": profile, "record": record}, sort_keys=True,
                         separators=(",", ":"), allow_nan=False, ensure_ascii=False).encode()
    if len(payload) > 1024 * 1024:
        raise RecordError("derived_payload_too_large")
    return payload
