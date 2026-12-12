"""Project source fields from a durable alert. Store the exact bytes before first I/O."""

import json
from datetime import UTC, datetime
from ipaddress import ip_address
import re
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


def reviewed_values(candidates, normalize):
    """Use the first populated source field, including its bounded multivalue observations."""
    for candidate in candidates:
        values = candidate[:16] if isinstance(candidate, list) else [candidate]
        accepted = list(dict.fromkeys(result for value in values if (result := normalize(value)) is not None))
        if accepted:
            return accepted[0] if len(accepted) == 1 else accepted
    return None


def source_address(value):
    if not isinstance(value, str) or len(value) > 64 or '%' in value:
        return None
    try:
        return str(ip_address(value.strip()))
    except ValueError:
        return None


def source_host(value):
    if not isinstance(value, str) or len(value) > 254 or source_address(value):
        return None
    value = value.strip().rstrip('.')
    labels = value.split('.')
    if all(re.fullmatch(r'[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?', label) for label in labels):
        if any(c.isalpha() for c in value):
            return value
    return None


def source_scope(value):
    return value if isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,95}', value) else None


def reviewed_observations(original):
    # Read the original vendor record. The canonical wrapper's device.name
    # can be populated from the normalized victim/indexer fallback.
    def field_value(path):
        parent, dot, leaf = path.partition('.')
        value = original.get(parent)
        return value.get(leaf) if dot and isinstance(value, dict) else value if not dot else None

    fields = (
        ('src_ip', ('src_ip', 'src_endpoint.ip', 'src'), source_address),
        ('dst_ip', ('dst_ip', 'dest_ip', 'dst_endpoint.ip', 'dest'), source_address),
        ('host', ('observed_host', 'dvc'), source_host),
        ('src_host', ('src_host', 'src_endpoint.hostname', 'src'), source_host),
        ('dst_host', ('dst_host', 'dest_nt_host', 'dst_endpoint.hostname', 'dest'), source_host),
    )
    observations = {'network_scope': source_scope(original.get('network_scope'))}
    scopes = original.get('network_scopes')
    per_field = {}
    for field, aliases, parser in fields:
        for path in aliases:
            value = reviewed_values((field_value(path),), parser)
            if value is not None:
                observations[field] = value
                if isinstance(scopes, dict) and (scope := source_scope(scopes.get(path))) is not None:
                    per_field[field] = scope
                break
    observations['network_scopes'] = per_field or None
    observations.setdefault('src_ip', None)
    return observations


def curated_alert_field_observations(payload, *, role_aware=False):
    """Fill gaps from Splunk notable result columns kept under llm_payload.alert_fields.

    OCSF wrapping often drops result-row ``src`` / ``dest_ip`` from the vendor
    original, while the curated alert_fields mirror still carries them. Promote
    only validated addresses/hosts so Graph Explorer can resolve attacker IPs.
    """
    fields = obj(payload.get("alert_fields")) if payload else {}
    if not fields:
        return {}
    observations = {}
    src = reviewed_values((fields.get("src_ip"), fields.get("src"), fields.get("clientip")), source_address)
    if src is not None:
        observations["src_ip"] = src
    dst = reviewed_values((fields.get("dest_ip"), fields.get("dst_ip")), source_address)
    if dst is not None:
        observations["dst_ip"] = dst
    if role_aware:
        for role, aliases in (
            ("host", ("observed_host",)),
            ("src_host", ("src_host", "src")),
            ("dst_host", ("dst_host", "dest_nt_host", "dest")),
        ):
            value = reviewed_values((fields.get(key) for key in aliases), source_host)
            if value is not None:
                observations[role] = value
        return observations
    host = reviewed_values(
        (fields.get("dest_nt_host"), fields.get("observed_host"), fields.get("host"), fields.get("dest")),
        source_host,
    )
    if host is not None:
        observations["dst_host"] = host
    return observations


def first_source_time(*values):
    for value in values:
        try:
            return source_time(value)
        except RecordError:
            continue
    return None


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
    api = obj(payload.get("_meta")).get("mode") == "enriched_from_api"
    if api and payload.get("alert_id") not in (None, row_id):
        raise RecordError("conflicting_soc_alert_identity")
    finding = obj(raw.get("finding") or original.get("finding"))
    notable = original.get("notable_id") or original.get("source_guid") or (None if api else payload.get("alert_id"))
    event_ids = original.get("source_event_ids") or []
    if not isinstance(event_ids, list):
        raise RecordError("invalid_source_event_ids")
    event_ids = [*event_ids, original.get("source_event_id"), original.get("event_id")]
    # Older Fusion rows copied the OCSF finding UID to source_event_ids.
    stored_ids = snapshot.get("source_event_ids") or []
    if not isinstance(stored_ids, list):
        raise RecordError("invalid_source_event_ids")
    event_ids.extend(v for v in stored_ids if v != finding.get("uid"))
    ids = [v for v in event_ids if isinstance(v, str) and v.strip()]
    if not any(isinstance(v, str) and v.strip() for v in [notable, finding.get("uid"), *ids]):
        raise RecordError("missing_source_identity")
    version_number = snapshot.get('producer_projection_version')
    reviewed = version_number in (2, 3)
    occurrence = payload.get("event_time") or payload.get("alert_time") or original.get("_time") or original.get("event_time")
    version = original.get("source_updated_at") or original.get("updated_at") or payload.get("source_updated_at")
    times = {}
    if reviewed:
        occurrence = first_source_time(original.get('event_time'), original.get('event_epoch'))
        attribution = 'original_event'
        if original.get('event_time_source') == 'alert_time_fallback':
            attribution = 'original_alert_fallback'
        if not occurrence:
            occurrence = first_source_time(payload.get('event_time'))
            attribution = 'reported_event_fallback'
        alert_time = first_source_time(original.get('alert_time'), original.get('_time'), payload.get('alert_time'))
        if not occurrence:
            occurrence, attribution = alert_time, 'alert_time_fallback'
        times = {'alert_time': alert_time, 'event_time_source': attribution}
    occurrence = source_time(occurrence)
    if version is not None:
        version = source_time(version)
    if not reviewed and payload.get("event_time"):
        payload["event_time"] = occurrence
    if payload.get("alert_time"):
        payload["alert_time"] = first_source_time(payload["alert_time"]) if reviewed else source_time(payload["alert_time"])
    rule = snapshot.get("rule_id") or original.get("detection_id")
    observations = reviewed_observations(original) if reviewed else {"src_ip": original.get("src_ip")}
    for field, value in curated_alert_field_observations(payload, role_aware=version_number == 3).items():
        if observations.get(field) is None:
            observations[field] = value
    if not any(
        (
            rule,
            snapshot.get("rule_name"),
            payload.get("rule_name"),
            payload.get("entity"),
            payload.get("alert_fields"),
            original.get("search_name"),
            any(observations.get(field) for field in ('src_ip', 'dst_ip', 'host', 'src_host', 'dst_host')),
        )
    ):
        raise RecordError("no_event_information")
    record = {
        "alert_row_id": row_id,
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
        **observations,
    }
    if reviewed:
        record.update(times)
    record = {k: v for k, v in record.items() if v is not None}
    data = json.dumps(
        {"profile": PROFILE, "record": record}, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")
    ).encode()
    if len(data) > MAX_BODY_BYTES:
        raise RecordError("record_too_large")
    return data
