"""Layer 2 — Entity-aware logical alert identity.

Excludes mutable fields (severity, disposition). Different hosts/users stay
separate. Missing entities use typed sentinels so unknowns do not collapse
across unrelated alerts of the same rule.

HARD CONTRACT — do not break the dedupe key (see
``docs/plans/REPORT-20261220-alerts-grouping-dedupe-fa.md``):

* Row-level mutable/lifecycle fields (``status``, ``funnel_stage``,
  ``correlation_decision_reason``, ``disposition``, ``severity``, ``case_id``,
  timestamps, AI/assignment fields, ...) MUST NOT enter ``alert_logical_key``
  or ``_outcome_discriminator``. They live in ``_MUTABLE_ROW_FIELDS`` and are
  stripped before outcome extraction. Triage status is merged on the winner by
  ``exact_dedupe.merged_alert_status`` instead.
* Outcome discrimination must see ONLY event content. Real event outcome
  fields (HTTP status, ``action``, ``granted_access``, ...) must still split
  observations; see ``services/api/tests/test_dedup_three_layer.py``.
* Risk-Based Alerting stores ``risk_object`` / ``risk_object_type`` at the top
  level of ``llm_payload``; ``extract_identity_entities`` must keep reading
  them, otherwise risk alerts degrade to ``entity:unknown:<alert_id>`` and
  never group.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from app._vendor.correlation_core import is_ambient_account
from app._vendor.outcome_identity import extract_outcome_discriminator

ALERT_IDENTITY_VERSION = "alert:v2"

_IPV4_RE = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$"
)
_HASH_RE = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")
_SID_RE = re.compile(r"^S-1-\d+(-\d+)+$", re.IGNORECASE)
_GUID_RE = re.compile(
    r"^\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?$",
    re.IGNORECASE,
)
# Top-level fields on the alerts row that change over an alert's lifetime and
# are not part of its event content. Outcome extraction must not see them,
# otherwise triage state splits duplicates.
#
# DO NOT REMOVE OR SHRINK THIS SET WITHOUT EXPLICIT OWNER APPROVAL. Live bug
# fixed here (Ngrok Reverse Proxy): two rows with the same host/time/reply_code
# differed only by status=new vs in_progress, which produced outcome
# ``new|status:0`` vs ``in_progress|status:0`` and two dedupe keys.
#
# Rule: anything an analyst or workflow can change after ingest belongs here.
# Event content fields (e.g. ``alert_fields.status_code``, ``action``,
# ``granted_access``) must remain visible so material differences still split.
# Guard tests: ``test_mutable_row_state_does_not_split_identity``,
# ``test_mutable_row_state_keeps_material_outcome_split``,
# ``test_event_status_code_still_splits_identity`` in
# ``services/api/tests/test_dedup_three_layer.py``.
# See docs/plans/REPORT-20261220-alerts-grouping-dedupe-fa.md.
_MUTABLE_ROW_FIELDS = frozenset(
    {
        "id",
        "tenant_id",
        "title",
        "severity",
        "disposition",
        "status",
        "funnel_stage",
        "correlation_decision_reason",
        "case_id",
        "canonical_alert_id",
        "dedup_hash",
        "alert_dedup_key",
        "occurrence_count",
        "created_at",
        "updated_at",
        "event_time",
        "first_seen",
        "last_seen",
        "snoozed_until",
        "snoozed_by_id",
        "assigned_to_id",
        "ai_summary",
        "ai_recommendations",
        "confidence",
        "confidence_label",
        "confidence_rationale",
        "priority",
        "category",
        "resolved_by_type",
        "source_event_ids",
    }
)
_NONE = {"", "none", "null", "n/a", "-", "—", "unknown"}


def _norm_text(value: Any) -> str:
    text = str(value or "").strip().strip("'\"")
    if not text or text.lower() in _NONE:
        return ""
    return text


def _norm_ip(value: Any) -> str:
    text = _norm_text(value)
    if not text:
        return ""
    text = text.strip("[]")
    if "/" in text:
        text = text.split("/", 1)[0]
    if not _IPV4_RE.match(text) and ":" not in text:
        return ""
    return text.lower()


def _norm_host(value: Any) -> str:
    text = _norm_text(value)
    if not text:
        return ""
    # Do not treat IPs or GUIDs as hosts here — callers split roles.
    # GUID rejection is intentional: Okta "Multiple Users" notables put a
    # correlation UUID in ``dest``; treating it as a host made the identity
    # meaningless. See REPORT-20261220-alerts-grouping-dedupe-fa.md.
    if _IPV4_RE.match(text) or (":" in text and text.count(":") >= 2):
        return ""
    if _GUID_RE.match(text):
        return ""
    return text.lower().rstrip(".")


def _norm_user(value: Any) -> str:
    text = _norm_text(value)
    if not text:
        return ""
    if _SID_RE.match(text):
        return text.upper()
    return text.lower()


def _norm_hash(value: Any) -> str:
    text = _norm_text(value)
    if text and _HASH_RE.match(text):
        return text.lower()
    return ""


def _first_list(values: Any) -> list[Any]:
    if values is None:
        return []
    if isinstance(values, list):
        return values
    return [values]


def _iter_scalars(value: Any):
    """Flatten multi-value alert fields (e.g. Okta user/src arrays).

    Identity must see EVERY value of an array field, not only the first item:
    Okta notables emit ``user`` / ``src`` / ``Country`` as lists, and dropping
    the remaining values loses users from the key and the context line. Keep
    this flattening when adding new entity fields.
    """
    if isinstance(value, (list, tuple, set)):
        for item in value:
            yield from _iter_scalars(item)
    elif isinstance(value, dict):
        return
    elif value is not None:
        yield value


def _field_value(row: dict[str, Any], af: dict[str, Any], key: str) -> Any:
    value = row.get(key)
    if value in (None, "", []):
        value = af.get(key)
    return value


def _outcome_discriminator(row: dict[str, Any]) -> str:
    """Return a stable outcome discriminator for exact-dedup identity.

    Only event content contributes; mutable triage/row state is stripped so
    the same observation keeps the same key before and after status changes
    (bug fixed: status=new vs in_progress changed the key).

    Never pass ``row`` directly to ``extract_outcome_discriminator`` — the
    stripping below is what keeps ``alerts.status`` and other lifecycle
    columns out of the key. Only event-content outcome fields may split.
    """
    content = {k: v for k, v in row.items() if k not in _MUTABLE_ROW_FIELDS}
    return extract_outcome_discriminator(content)


def _from_alert_fields(row: dict[str, Any]) -> dict[str, Any]:
    payload = row.get("llm_payload") if isinstance(row.get("llm_payload"), dict) else {}
    fields = payload.get("alert_fields") if isinstance(payload.get("alert_fields"), dict) else {}
    raw = row.get("raw_event") if isinstance(row.get("raw_event"), dict) else {}
    nested = {}
    for blob in (payload, raw, row.get("enrichment_data")):
        if isinstance(blob, dict):
            af = blob.get("alert_fields")
            if isinstance(af, dict):
                nested.update(af)
    nested.update(fields)
    return nested


def extract_identity_entities(row: dict[str, Any]) -> dict[str, list[str]]:
    """Extract typed entities used for Layer-2 identity (multi-value, deduped)."""
    af = _from_alert_fields(row)
    hosts: list[str] = []
    users: list[str] = []
    src_ips: list[str] = []
    dst_ips: list[str] = []
    hashes: list[str] = []
    processes: list[str] = []
    domains: list[str] = []

    def add(bucket: list[str], value: str) -> None:
        if value and value not in bucket:
            bucket.append(value)

    for key in (
        "hostname",
        "host",
        "dvc",
        "Computer",
        "computer",
        "dest_host",
        "dst_host",
        "source_host",
        "src_host",
        "source",
        "src",
        "destination_host",
        "dest",
        "dst",
        "endpoint",
    ):
        for value in _iter_scalars(_field_value(row, af, key)):
            add(hosts, _norm_host(value))
    # extracted_host is a separate alias — keep out of primary host identity unless alone
    for item in _first_list(row.get("affected_hosts")):
        if isinstance(item, dict):
            add(hosts, _norm_host(item.get("value") or item.get("host")))
        else:
            add(hosts, _norm_host(item))

    # Risk-Based Alerting stores the entity at llm_payload top level, not in
    # alert_fields. Without it every risk alert degrades to entity:unknown:<id>
    # and each row gets a different key (bug fixed: "Risk - 24 Hour Risk
    # Threshold Exceeded" rows on win-dc-892 stayed separate).
    #
    # Keep reading top-level ``llm_payload.risk_object`` / ``risk_object_type``
    # (then ``entity``/``entity_type`` and alert_fields fallbacks).
    # Guard tests: ``test_risk_alert_uses_top_level_risk_object_for_identity``,
    # ``test_guid_dest_is_not_host_and_list_fields_are_flattened``.
    payload = (
        row.get("llm_payload") if isinstance(row.get("llm_payload"), dict) else {}
    )
    risk_type = _norm_text(
        row.get("risk_object_type")
        or payload.get("risk_object_type")
        or payload.get("entity_type")
        or af.get("risk_object_type")
        or af.get("entity_type")
    ).lower()
    risk_object = (
        row.get("risk_object")
        or payload.get("risk_object")
        or payload.get("entity")
        or af.get("risk_object")
        or af.get("entity")
    )
    if risk_type in {"system", "host", "hostname"}:
        for value in _iter_scalars(risk_object):
            add(hosts, _norm_host(value))
    elif risk_type in {"user", "account"}:
        for value in _iter_scalars(risk_object):
            add(users, _norm_user(value))

    for key in ("username", "user", "src_user", "user_id", "User", "account"):
        for value in _iter_scalars(_field_value(row, af, key)):
            add(users, _norm_user(value))
    for item in _first_list(row.get("affected_users")):
        if isinstance(item, dict):
            add(users, _norm_user(item.get("value") or item.get("user")))
        else:
            add(users, _norm_user(item))

    for key in ("src_ip", "src", "source_ip", "client_ip"):
        for value in _iter_scalars(_field_value(row, af, key)):
            add(src_ips, _norm_ip(value))
    for key in ("dest_ip", "dst_ip", "destination_ip", "dest", "dst"):
        for value in _iter_scalars(_field_value(row, af, key)):
            add(dst_ips, _norm_ip(value))
    for item in _first_list(row.get("affected_ips")):
        if isinstance(item, dict):
            add(src_ips, _norm_ip(item.get("value") or item.get("ip")))
        else:
            add(src_ips, _norm_ip(item))

    for key in ("file_hash", "sha256", "sha1", "md5", "hash"):
        for value in _iter_scalars(_field_value(row, af, key)):
            add(hashes, _norm_hash(value))
    for ioc in _first_list(row.get("iocs")):
        if not isinstance(ioc, dict):
            continue
        kind = str(ioc.get("type") or ioc.get("kind") or "").lower()
        val = ioc.get("value") or ioc.get("ip") or ioc.get("hash")
        if kind in {"ip", "ipv4", "ipv6", "address"}:
            add(dst_ips, _norm_ip(val))
        elif kind in {"hash", "sha256", "sha1", "md5", "filehash"}:
            add(hashes, _norm_hash(val))
        elif kind in {"domain", "dns"}:
            add(domains, _norm_host(val))

    for key in ("process_name", "process", "Image", "ParentImage"):
        for value in _iter_scalars(_field_value(row, af, key)):
            p = _norm_text(value)
            if p:
                add(processes, p.lower())

    for key in ("domain", "query", "url_domain"):
        for value in _iter_scalars(_field_value(row, af, key)):
            add(domains, _norm_host(value))

    alias_host = _norm_host(af.get("extracted_host") or row.get("extracted_host"))
    alias_hosts: list[str] = []
    if alias_host:
        if not hosts:
            # Only promote alias into primary hosts when no verified host exists.
            add(hosts, alias_host)
        elif alias_host not in hosts:
            # Preserve SH2 vs FQDN Computer as distinct — never equate silently.
            alias_hosts.append(alias_host)

    return {
        "hosts": hosts,
        "users": users,
        "src_ips": src_ips,
        "dst_ips": dst_ips,
        "hashes": hashes,
        "processes": processes,
        "domains": domains,
        "alias_hosts": alias_hosts,
    }


def _rule_identity(row: dict[str, Any]) -> str:
    rule_id = _norm_text(row.get("rule_id")).lower()
    if rule_id:
        return f"id:{rule_id}"
    rule_name = _norm_text(row.get("rule_name") or row.get("title")).lower()
    return f"name:{rule_name}" if rule_name else "name:"


def _primary_entity_token(
    entities: dict[str, list[str]],
    row: dict[str, Any] | None = None,
) -> str:
    """Stable primary entity for identity — prefer host, then strong user, then IP/hash."""
    if entities["hosts"]:
        return f"host:{entities['hosts'][0]}"

    strong_users = [
        value
        for value in entities["users"]
        if not is_ambient_account(value)
    ]
    if strong_users:
        return f"user:{strong_users[0]}"
    if entities["dst_ips"]:
        return f"dst:{entities['dst_ips'][0]}"
    if entities["src_ips"]:
        return f"src:{entities['src_ips'][0]}"
    if entities["hashes"]:
        return f"hash:{entities['hashes'][0]}"
    if entities["domains"]:
        return f"domain:{entities['domains'][0]}"
    if entities["processes"]:
        return f"proc:{entities['processes'][0]}"
    alert_id = str((row or {}).get("id") or "").strip().lower()
    if alert_id:
        return f"entity:unknown:{alert_id}"
    return "entity:unknown"


def alert_logical_key_parts(row: dict[str, Any]) -> dict[str, Any]:
    """Structured parts for hashing / explainability (no severity/disposition)."""
    entities = extract_identity_entities(row)
    tenant = str(row.get("tenant_id") or "").strip().lower()
    source = _norm_text(row.get("connector_type") or row.get("source") or "").lower()
    payload = row.get("llm_payload") if isinstance(row.get("llm_payload"), dict) else {}
    detection_type = _norm_text(
        row.get("detection_type") or payload.get("detection_type")
    ).lower()
    security_domain = _norm_text(
        row.get("security_domain") or payload.get("security_domain")
    ).lower()
    return {
        "v": ALERT_IDENTITY_VERSION,
        "tenant_id": tenant,
        "source": source,
        "rule": _rule_identity(row),
        "detection_type": detection_type,
        "security_domain": security_domain,
        "primary_entity": _primary_entity_token(entities, row),
        # Secondary anchors reduce false merges when primary is sparse.
        "hosts": entities["hosts"][:5],
        "users": entities["users"][:5],
        "src_ips": entities["src_ips"][:5],
        "dst_ips": entities["dst_ips"][:5],
        "hashes": entities["hashes"][:3],
        "outcome": _outcome_discriminator(row),
    }


def alert_logical_key(row: dict[str, Any]) -> str:
    """Versioned SHA-256 logical alert identity (Layer 2)."""
    parts = alert_logical_key_parts(row)
    canonical = json.dumps(parts, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return f"{ALERT_IDENTITY_VERSION}:{digest}"


def within_dedup_window(
    a: dict[str, Any],
    b: dict[str, Any],
    *,
    window_seconds: int,
) -> bool:
    """True when event/created times of a and b fall within the window."""
    def _ts(row: dict[str, Any]) -> float | None:
        for key in ("event_time", "created_at", "first_seen_at"):
            val = row.get(key)
            if val is None:
                continue
            if hasattr(val, "timestamp"):
                return float(val.timestamp())
            try:
                from datetime import datetime

                if isinstance(val, str):
                    return datetime.fromisoformat(val.replace("Z", "+00:00")).timestamp()
            except (TypeError, ValueError):
                continue
        return None

    ta = _ts(a)
    tb = _ts(b)
    if ta is None or tb is None:
        # Without reliable times, do not expand the window arbitrarily —
        # treat as in-window only when both missing (same batch collapse).
        return ta is None and tb is None
    return abs(ta - tb) <= max(1, window_seconds)
