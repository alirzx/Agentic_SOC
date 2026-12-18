"""Project source fields from a durable alert. Store the exact bytes before first I/O."""

import json
import re
from datetime import UTC, datetime
from uuid import UUID

from app.services.tkg_evaluation.constants import PROFILE
from app.services.tkg_evaluation.sender import MAX_BODY_BYTES, RecordError


def obj(value):
    if value is None:
        return {}
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            raise RecordError("malformed_json") from None
    if not isinstance(value, dict):
        raise RecordError("invalid_object")
    return value


def source_event_ids(value):
    if value is None or value == "":
        return []
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            raise RecordError("invalid_source_event_ids") from None
    if not isinstance(value, list):
        raise RecordError("invalid_source_event_ids")
    return value


def optional_uuid(value, error_code):
    if value in (None, ""):
        return None
    try:
        return str(UUID(str(value)))
    except (TypeError, ValueError):
        raise RecordError(error_code) from None


def context_values(value, error_code):
    if value in (None, ""):
        return []
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            raise RecordError(error_code) from None
    if not isinstance(value, list):
        raise RecordError(error_code)
    values = []
    for item in value[:200]:
        if isinstance(item, (str, int, float)) and not isinstance(item, bool):
            text = str(item).strip()
            if text and text not in values:
                values.append(text[:512])
    return values


def source_time(value):
    try:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return datetime.fromtimestamp(value, UTC).isoformat()
        if isinstance(value, str) and re.fullmatch(r"\d{9,10}(?:\.\d{1,9})?", value):
            return datetime.fromtimestamp(float(value), UTC).isoformat()
        parsed = datetime.fromisoformat(value)
        if parsed.utcoffset() is not None:
            return parsed.isoformat()
    except (TypeError, ValueError, OverflowError, OSError):
        pass
    raise RecordError("missing_or_invalid_source_time")


def original_splunk_event(raw):
    """Recover the vendor record from current OCSF envelopes and compact legacy rows."""
    node = obj(raw.get("raw_data")) if raw.get("raw_data") is not None else raw
    for _ in range(4):
        nested = node.get("raw_event")
        if nested is None:
            return node
        node = obj(nested)
    if node.get("raw_event") is not None:
        raise RecordError("source_event_nesting_limit")
    return node


def deduplicate_process_identity(payload):
    fields = payload.get("alert_fields")
    if not isinstance(fields, dict):
        return payload
    process = fields.get("process")
    process_path = fields.get("process_path")
    if not isinstance(process, str) or not isinstance(process_path, str):
        return payload
    if process.strip().casefold() != process_path.strip().casefold():
        return payload
    return {
        **payload,
        "alert_fields": {key: value for key, value in fields.items() if key != "process"},
    }


def freeze(snapshot, binding):
    if snapshot.get("connector_type") != "splunk" or binding.source_system != "splunk":
        raise RecordError("unsupported_profile")
    if str(binding.connector_id) != str(snapshot.get("connector_id")) or not binding.connector_id:
        raise RecordError("source_scope_mismatch")
    try:
        row_id = str(UUID(str(snapshot["id"])))
    except (KeyError, ValueError):
        raise RecordError("invalid_alert_row_id") from None
    raw = obj(snapshot.get("raw_event"))
    for key, expected in (("source_connector_id", binding.connector_id), ("tenant_uid", binding.tenant_id)):
        if raw.get(key) is not None and str(raw[key]) != str(expected):
            raise RecordError("source_scope_mismatch")
    original = original_splunk_event(raw)
    payload = obj(snapshot.get("llm_payload") or original.get("llm_payload"))
    for _ in range(4):
        if "llm_payload" not in payload:
            break
        payload = obj(payload["llm_payload"])
    if "llm_payload" in payload:
        raise RecordError("llm_payload_nesting_limit")
    payload = deduplicate_process_identity(payload)
    api = obj(payload.get("_meta")).get("mode") == "enriched_from_api"
    if api and payload.get("alert_id") not in (None, row_id):
        raise RecordError("conflicting_soc_alert_identity")
    finding = obj(raw.get("finding") or original.get("finding"))
    notable = original.get("notable_id") or original.get("source_guid") or (None if api else payload.get("alert_id"))
    event_ids = source_event_ids(original.get("source_event_ids"))
    event_ids = [*event_ids, original.get("source_event_id"), original.get("event_id")]
    # Older Fusion rows copied the OCSF finding UID to source_event_ids.
    stored_ids = source_event_ids(snapshot.get("source_event_ids"))
    event_ids.extend(v for v in stored_ids if v != finding.get("uid"))
    ids = [v for v in event_ids if isinstance(v, str) and v.strip()]
    if not any(isinstance(v, str) and v.strip() for v in [notable, finding.get("uid"), *ids]):
        raise RecordError("missing_source_identity")
    occurrence = payload.get("event_time") or payload.get("alert_time") or original.get("_time") or original.get("event_time")
    version = original.get("source_updated_at") or original.get("updated_at") or payload.get("source_updated_at")
    occurrence = source_time(occurrence)
    if version is not None:
        version = source_time(version)
    if payload.get("event_time"):
        payload["event_time"] = occurrence
    if payload.get("alert_time"):
        payload["alert_time"] = source_time(payload["alert_time"])
    rule = snapshot.get("rule_id") or original.get("detection_id")
    if not any(
        (
            rule,
            snapshot.get("rule_name"),
            payload.get("rule_name"),
            payload.get("entity"),
            payload.get("alert_fields"),
            original.get("search_name"),
            original.get("src_ip"),
        )
    ):
        raise RecordError("no_event_information")
    case_id = optional_uuid(snapshot.get("case_id"), "invalid_case_id")
    canonical_alert_id = optional_uuid(snapshot.get("canonical_alert_id"), "invalid_canonical_alert_id")
    occurrence_count = snapshot.get("occurrence_count") or 1
    if not isinstance(occurrence_count, int) or isinstance(occurrence_count, bool) or occurrence_count < 1:
        raise RecordError("invalid_occurrence_count")
    affected_hosts = context_values(snapshot.get("affected_hosts"), "invalid_affected_hosts")
    affected_users = context_values(snapshot.get("affected_users"), "invalid_affected_users")
    affected_ips = context_values(snapshot.get("affected_ips"), "invalid_affected_ips")
    funnel_stage = snapshot.get("funnel_stage")
    record = {
        "alert_row_id": row_id,
        "case_id": case_id,
        "canonical_alert_id": canonical_alert_id,
        "occurrence_count": occurrence_count,
        "is_canonical": canonical_alert_id is None and funnel_stage != "deduplicated",
        "funnel_stage": funnel_stage,
        "correlation_state": snapshot.get("correlation_state"),
        "normalizer_version": snapshot.get("normalizer_version"),
        "affected_hosts": affected_hosts or None,
        "affected_users": affected_users or None,
        "affected_ips": affected_ips or None,
        "event_time": occurrence,
        "source_updated_at": version,
        "source_revision_id": original.get("source_revision_id") or payload.get("source_revision_id"),
        "tenant_id": binding.tkg_tenant,
        "source_system": binding.source_system,
        "source_instance": binding.source_instance,
        "connector_id": str(binding.connector_id),
        "notable_id": notable,
        "finding": {"uid": finding["uid"]} if finding.get("uid") else None,
        "source_event_ids": list(dict.fromkeys(ids)),
        "rule_id": rule,
        "title": original.get("search_name") or snapshot.get("title"),
        "rule_name": snapshot.get("rule_name"),
        "ocsf_class_uid": snapshot.get("ocsf_class_uid"),
        "llm_payload": payload,
        "src_ip": original.get("src_ip"),
    }
    record = {k: v for k, v in record.items() if v is not None}
    data = json.dumps(
        {"profile": PROFILE, "record": record}, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")
    ).encode()
    if len(data) > MAX_BODY_BYTES:
        raise RecordError("record_too_large")
    return data
