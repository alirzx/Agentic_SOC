"""Versioned exact identity for connector-normalized Splunk observations."""

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID, uuid5

from app.models.alert import ALERT_ID_NAMESPACE, RawAlert

VERSION = "splunk-content-v1"

# These are fields on the known transport or vendor paths only. Nested evidence
# keeps its timestamps, digests, unknown fields and array order.
OCSF_TRANSPORT = {"event_id", "time", "ingest_time", "raw_data"}
SPLUNK_OCCURRENCE = {"notable_id", "event_id", "event_id_guid", "source_guid",
                     "source_event_id", "_cd", "_time", "_indextime"}
CONNECTOR_TRANSPORT = {"external_id", "event_id", "created_at", "ingest_time", "payload_hash", "raw_event"}
SOURCE_IDS = ("notable_id", "event_id_guid", "source_guid", "source_event_id", "event_id", "_cd")


@dataclass(frozen=True)
class ContentIdentity:
    digest: str
    alert_id: UUID
    occurrence_key: str
    event_time: datetime | None


def _object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("ambiguous JSON object")
    return result


def _digest(value):
    encoded = json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode()).hexdigest()


def _source_time(value):
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        return None
    try:
        try:
            return datetime.fromtimestamp(float(value), UTC)
        except ValueError:
            if not isinstance(value, str):
                return None
            parsed = datetime.fromisoformat(value)
            return parsed.astimezone(UTC) if parsed.tzinfo else None
    except (ValueError, OverflowError, OSError):
        return None


def _unordered(value):
    if isinstance(value, list):
        return sorted(value, key=lambda row: json.dumps(row, sort_keys=True, ensure_ascii=False))
    return value


def canonical_content(alert: RawAlert) -> ContentIdentity | None:
    raw = alert.raw_event
    meta = raw.get("metadata")
    if (alert.connector_type != "splunk" or not alert.connector_id or not alert.rule_id
            or not alert.ocsf_class_uid or raw.get("class_uid") != alert.ocsf_class_uid
            or not isinstance(meta, dict) or not meta.get("version")
            or str(raw.get("source_connector_id")) != str(alert.connector_id)
            or str(raw.get("tenant_uid")) != str(alert.tenant_id)):
        return None
    envelope = raw.get("raw_data")
    try:
        if isinstance(envelope, str):
            envelope = json.loads(envelope, object_pairs_hook=_object)
        if not isinstance(envelope, dict) or envelope.get("source") not in {"splunk", "splunk_enterprise"}:
            return None
        vendor = envelope.get("raw_event")
        if not isinstance(vendor, dict):
            return None
        if not any(vendor.get(key) for key in ("src", "dest", "src_ip", "dest_ip", "dst_ip",
                                               "user", "dvc", "host", "Computer", "file_hash", "sha256", "_raw")):
            return None

        # Alert.event_time can fall back to transport ingestion, so accept only
        # an occurrence clock independently present in the source record.
        event_time = _source_time(vendor.get("_time")) or _source_time(envelope.get("created_at"))
        vendor_ids = {key: vendor[key] for key in SOURCE_IDS if vendor.get(key)}
        if not vendor_ids and event_time is None:
            return None

        observation = {key: value for key, value in raw.items() if key not in OCSF_TRANSPORT}
        observation["metadata"] = {key: value for key, value in meta.items() if key != "ingested_time"}
        if isinstance(observation.get("finding"), dict):
            observation["finding"] = {key: value for key, value in observation["finding"].items() if key != "uid"}
        evidence = {key: value for key, value in vendor.items() if key not in SPLUNK_OCCURRENCE}
        connector = {key: value for key, value in envelope.items() if key not in CONNECTOR_TRANSPORT}
        if "mitre_attck" in observation:
            observation["mitre_attck"] = _unordered(observation["mitre_attck"])
        if "mitre_techniques" in connector:
            connector["mitre_techniques"] = _unordered(connector["mitre_techniques"])
        if "entities" in connector and isinstance(connector["entities"], list) and all(
            isinstance(entity, dict) and "type" in entity and "value" in entity for entity in connector["entities"]
        ):
            connector["entities"] = _unordered(connector["entities"])
        curated = alert.llm_payload
        # These fields refer to the notable occurrence. The rest of the
        # curated evidence is deliberately preserved, including nested fields.
        if isinstance(curated, dict):
            curated = {key: value for key, value in curated.items()
                       if key not in {"alert_id", "event_time", "alert_time", "notable_id"}}
        fields = alert.model_dump(include={
            "source", "title", "description", "severity", "src_ip", "dst_ip", "hostname", "username",
            "file_hash", "domain", "url", "rule_id", "rule_name", "mitre_tactics", "mitre_techniques",
        }, mode="json")
        for field in ("mitre_tactics", "mitre_techniques"):
            fields[field] = sorted(set(fields[field]))
        digest = _digest([VERSION, str(alert.tenant_id), str(alert.connector_id), observation,
                          connector, evidence, fields, curated])
        occurrence = _digest([digest, vendor_ids, event_time.isoformat() if event_time else None])
    except (TypeError, ValueError, RecursionError):
        return None
    return ContentIdentity(digest, uuid5(ALERT_ID_NAMESPACE, f"{VERSION}:{digest}"), occurrence, event_time)
