"""Splunk enrichment service — builds ``llm_payload`` for alerts.

When a Splunk notable arrives via the simple-query path (or any custom SPL
that does not already produce ``llm_payload``), the connector stores the raw
alert fields but omits the rich LLM evidence envelope.  This service fills
that gap on demand.

Two-stage enrichment
--------------------
1. **Canonical connector payload** — posts the alert stash, tenant ID,
   connector ID, and rule name to the connectors service.  That service
   resolves the rule definition (SPL, templates, macros) through its
   tenant-scoped ``RuleContextTtlLru`` plus the durable
   ``splunk_rule_context`` table.  No live Splunk REST lookup runs here,
   so one enrichment never costs a per-alert Splunk search.

2. **Python payload builder** — assembles the ``llm_payload`` dict from the
   alert's stored fields, then merges the canonical connector payload into
   it.  Mirrors the shape ``_MISSION_CONTROL_PIPELINE`` produces, so agents
   and the workbench handle one schema regardless of the query mode.

The result is written back to ``alerts.llm_payload`` and a
``runbook_events`` row of ``kind='llm_payload'`` records what happened.

Security
--------
* No ``eval()`` / ``compile()``.
* Log injection: all external strings are sanitised inline (the standard
  ``str(v).replace("\\r","").replace("\\n"," ")[:N]`` pattern).
* Splunk credentials are read from the connector row's ``auth_config``
  (vault-encrypted at rest, decrypted by ``CredentialVault.decrypt_dict``).
  They are never logged or stored in the ledger.
* TLS: the connector's own ``ssl_verify`` flag is honoured; never silently
  disabled.
"""

from __future__ import annotations

import copy
import json
import logging
import re
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.alert import Alert
from app.models.connector import Connector
from app.security.credential_vault import CredentialVault
from app.services.runbook.recorder import record_event
from app.services.splunk_notable import _unwrap_splunk_stash

logger = logging.getLogger(__name__)

_MAX_MACRO = 40     # maximum macros to fetch per rule
_MACRO_SKIP = frozenset({
    "security_content_summariesonly", "security_content_ctime",
    "drop_dm_object_name", "get_correlations", "get_risk_severity",
    "summariesonly", "notable", "risk_notable", "get_event_id",
    "get_rule_id", "detectable_name", "uptime2string",
    "convert_to_epoch", "isnum",
})
_MACRO_RE = re.compile(r"`([a-zA-Z0-9_]+)(?:`|\()")

def _safe(v: Any, max_len: int = 200) -> str:
    return str(v).replace("\r", "").replace("\n", " ")[:max_len]


# ── Splunk REST helpers ───────────────────────────────────────────────────────


def _splunk_auth_headers(auth_config: dict[str, Any]) -> dict[str, str]:
    token = str(auth_config.get("token") or "").strip()
    if token:
        return {"Authorization": f"Splunk {token}"}
    username = str(auth_config.get("username") or "").strip()
    password = str(auth_config.get("password") or "")
    import base64
    encoded = base64.b64encode(f"{username}:{password}".encode()).decode()
    return {"Authorization": f"Basic {encoded}"}


async def _splunk_get(
    client: httpx.AsyncClient,
    base_url: str,
    path: str,
    params: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """GET one Splunk REST endpoint.  Returns the parsed JSON or None."""
    url = f"{base_url.rstrip('/')}{path}"
    try:
        resp = await client.get(url, params={"output_mode": "json", **(params or {})})
        resp.raise_for_status()
        return resp.json()
    except Exception as exc:  # noqa: BLE001
        logger.debug(
            "splunk_enrichment.rest_failed url=%s error=%s",
            _safe(url, 120),
            _safe(exc),
        )
        return None


async def fetch_rule_details(
    base_url: str,
    auth_headers: dict[str, str],
    search_name: str,
    ssl_verify: bool,
) -> dict[str, Any]:
    """Fetch saved-search definition + macro definitions for one rule.

    Returns a dict with ``spl``, ``description``, ``macros`` (list), and
    ``caveats`` (list of strings describing what could not be fetched).
    """
    caveats: list[str] = []
    spl: str | None = None
    description: str | None = None
    title_template: str | None = None
    description_template: str | None = None
    macros: list[dict[str, Any]] = []

    async with httpx.AsyncClient(verify=ssl_verify, timeout=15.0, headers=auth_headers) as client:
        data = await _splunk_get(
            client,
            base_url,
            f"/servicesNS/-/-/saved/searches/{quote(search_name, safe='')}",
        )
        if data:
            entry = (data.get("entry") or [{}])[0]
            content = entry.get("content") or {}
            spl = content.get("search") or content.get("qualifiedSearch")
            description = content.get("description")
            title_template = content.get("action.notable.param.rule_title")
            description_template = content.get("action.notable.param.rule_description")
        else:
            caveats.append("saved_search_not_found")

        if spl:
            refs = sorted(
                set(_MACRO_RE.findall(spl)) - _MACRO_SKIP,
            )[:_MAX_MACRO]
            for ref in refs:
                mdata = await _splunk_get(
                    client, base_url,
                    f"/servicesNS/-/-/configs/conf-macros/{quote(ref, safe='')}",
                )
                if not mdata:
                    continue
                mc = ((mdata.get("entry") or [{}])[0]).get("content") or {}
                defn = mc.get("definition") or mc.get("body")
                mcat = (
                    "filter" if ref.endswith("_filter") else
                    "data_source" if re.match(r"^(sysmon|win_eventlog|linux_|macos_|.*_index)", ref) else
                    "process_match" if ref.startswith("process_") else
                    "config" if str(defn or "").strip().lstrip("-").replace(".", "").isdigit() else
                    "other"
                )
                is_active = (
                    "yes" if mcat == "filter" and defn and defn not in ("search *", "(not found)", "")
                    else "no"
                )
                macros.append({
                    "name": ref,
                    "category": mcat,
                    "is_active_filter": is_active,
                    "definition": defn or "(not found)",
                    "description": mc.get("description"),
                })
        else:
            caveats.append("rule_spl_unavailable")

    return {
        "spl": spl,
        "title_template": title_template,
        "description": description,
        "description_template": description_template,
        "macros": macros,
        "caveats": caveats,
    }


# ── Payload builder ───────────────────────────────────────────────────────────


def _first(value: Any) -> Any:
    if isinstance(value, (list, tuple)):
        for item in value:
            if item is not None and item != "":
                return item
        return None
    return value


def _iso(epoch: float | int | None) -> str | None:
    if epoch is None:
        return None
    try:
        return datetime.fromtimestamp(float(epoch), tz=UTC).isoformat()
    except (TypeError, ValueError, OSError):
        return None


def _date_context(epoch: float | None) -> dict[str, Any]:
    if epoch is None:
        return {"wday": None, "hour": None, "is_business_hours": "unknown"}
    try:
        dt = datetime.fromtimestamp(float(epoch), tz=UTC)
        hour = dt.hour
        wday = dt.strftime("%A")
        biz = (
            "yes" if 8 <= hour < 18 and wday in {"Monday", "Tuesday", "Wednesday", "Thursday", "Friday"}
            else "no"
        )
        return {"wday": wday, "hour": hour, "is_business_hours": biz}
    except (TypeError, ValueError, OSError):
        return {"wday": None, "hour": None, "is_business_hours": "unknown"}


_ARRAY_ANNOTATION_FIELDS = frozenset({
    "data_source",
    "mitre_attack",
    "analytic_story",
    "kill_chain_phases",
})


def _normalize_annotation_list(value: Any) -> list[str] | None:
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        items = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.startswith("["):
            try:
                parsed = json.loads(text)
            except (TypeError, ValueError, json.JSONDecodeError):
                parsed = None
            if isinstance(parsed, list):
                items = parsed
            else:
                items = text.split(";")
        else:
            items = text.split(";")
    else:
        items = [value]

    normalized: list[str] = []
    for item in items:
        if item is None:
            continue
        text = str(item).strip()
        if text and text not in normalized:
            normalized.append(text)
    return normalized or None


def _normalize_annotations(annotations: dict[str, Any]) -> dict[str, Any]:
    normalized = copy.deepcopy(annotations)
    for key in _ARRAY_ANNOTATION_FIELDS:
        if key in normalized:
            normalized[key] = _normalize_annotation_list(normalized[key])
    return normalized


def _annotations_from_raw(alert: Alert) -> dict[str, Any]:
    raw = alert.raw_event if isinstance(alert.raw_event, dict) else {}
    ann: dict[str, Any] = {}
    for key, field_name in {
        "mitre_attack": "annotations_mitre_attack",
        "analytic_story": "annotations_analytic_story",
        "kill_chain_phases": "annotations_kill_chain_phases",
        "cve": "annotations_cve",
        "cis20": "annotations_cis20",
        "nist": "annotations_nist",
        "data_source": "annotations_data_source",
        "type": "annotations_type",
        "type_list": "annotations_type_list",
    }.items():
        val = raw.get(field_name) or raw.get(key)
        ann[key] = val
    # Also check alert's own mitre fields
    if not ann.get("mitre_attack"):
        ann["mitre_attack"] = alert.mitre_techniques or None
    if not ann.get("analytic_story"):
        ann["analytic_story"] = None
    return _normalize_annotations(ann)


def build_llm_payload(alert: Alert, rule_details: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build a complete ``llm_payload`` from an alert row.

    ``rule_details`` comes from :func:`fetch_rule_details`.  When None or
    when fields are missing, the builder leaves them ``None`` and records
    the gap in ``_meta.caveats``.  It never invents a value.
    """
    caveats: list[str] = ["built_from_alert_fields"]
    rd = rule_details or {}

    raw = _unwrap_splunk_stash(
        alert.raw_event if isinstance(alert.raw_event, dict) else {}
    )

    existing_payload: dict[str, Any] = {}
    existing = getattr(alert, "llm_payload", None)
    if isinstance(existing, dict):
        existing_payload = dict(existing)
    elif isinstance(existing, str):
        try:
            parsed_existing = json.loads(existing)
            if isinstance(parsed_existing, dict):
                existing_payload = parsed_existing
        except (TypeError, ValueError, json.JSONDecodeError):
            pass

    # Timestamps
    alert_epoch: float | None = alert.created_at.timestamp() if alert.created_at else None
    event_epoch: float | None = alert.event_time.timestamp() if alert.event_time else None

    # Build rule-specific alert fields directly from the Splunk stash.
    # This intentionally has no correlation_rule_catalog dependency: any
    # Splunk notable may come from a server that is not represented by a seed
    # or runtime catalog row.
    # alert_fields is deliberately not derived here. Only the connector's
    # canonical builder owns the human-approved exclusion contract and can
    # safely distinguish fixed notable metadata from rule-specific fields.
    alert_fields = {}

    src_ip = _first(
        alert_fields.get("src_ip")
        or alert_fields.get("src")
        or alert_fields.get("srcip")
        or alert_fields.get("client_ip")
        or alert_fields.get("saddr")
        or raw.get("src_ip")
        or raw.get("src")
    )
    dest_ip = _first(
        alert_fields.get("dest_ip")
        or alert_fields.get("dest")
        or alert_fields.get("dst_ip")
        or alert_fields.get("dst")
        or alert_fields.get("daddr")
        or raw.get("dest_ip")
        or raw.get("dest")
    )
    # Web/WAF notables often lack a dedicated event_time column but still
    # carry attacker IPs — treat created/_time as first_event in that case so
    # correlation can seed a case.
    if event_epoch is not None:
        event_source = "first_event"
    elif src_ip or dest_ip:
        event_epoch = alert_epoch
        event_source = "first_event"
    else:
        event_source = "alert_time_fallback"

    annotations = _annotations_from_raw(alert)

    # Time window from raw fields
    info_min = raw.get("info_min_time")
    info_max = raw.get("info_max_time")
    info_search = raw.get("info_search_time")
    window: dict[str, Any] = {"earliest": None, "latest": None, "search_time": None, "source": "unknown"}
    try:
        if info_min and float(info_min) > 0:
            window["earliest"] = _iso(float(info_min))
            window["latest"] = _iso(float(info_max)) if info_max else None
            window["search_time"] = _iso(float(info_search)) if info_search else None
            window["source"] = "notable_info"
    except (TypeError, ValueError):
        pass
    if not window["earliest"]:
        caveats.append("time_window_unavailable")

    existing_rule = existing_payload.get("rule")
    existing_rule = existing_rule if isinstance(existing_rule, dict) else {}
    live_spl = rd.get("spl")
    effective_spl = live_spl or existing_rule.get("spl")
    if rd.get("caveats"):
        caveats.extend(rd["caveats"])
    if not effective_spl:
        caveats.append("rule_spl_unavailable")

    search_name = (
        existing_payload.get("rule_name")
        or alert.rule_name
        or _first(raw.get("search_name") or raw.get("source"))
        or alert.title
    )

    def _replace_rule_token(match: re.Match[str]) -> str:
        value = _first(raw.get(match.group(1)))
        return str(value) if value not in (None, "") else match.group(0)

    def _expand_rule_template(template: Any) -> str | None:
        if template in (None, ""):
            return None
        return re.sub(
            r"\$([A-Za-z_][A-Za-z0-9_.]*)\$",
            _replace_rule_token,
            str(template),
        )

    title_template = (
        rd.get("title_template")
        or existing_rule.get("title_template")
        or _first(raw.get("title_template_raw") or raw.get("orig_rule_title"))
    )
    description_template = (
        rd.get("description_template")
        or existing_rule.get("description_template")
        or _first(raw.get("description_template_raw") or raw.get("orig_rule_description"))
    )
    expanded_title = _expand_rule_template(title_template)
    expanded_description = _expand_rule_template(description_template)
    unresolved_token = re.compile(r"\$[A-Za-z_][A-Za-z0-9_.]*\$")

    resolved_title = existing_rule.get("title")
    if expanded_title and not unresolved_token.search(expanded_title):
        resolved_title = expanded_title

    description = existing_rule.get("description") or rd.get("description")
    if expanded_description and not unresolved_token.search(expanded_description):
        description = expanded_description
    description = (
        description
        or _first(raw.get("orig_rule_description"))
        or description_template
    )
    contributing = _first(raw.get("contributing_events_search"))
    risk_score = (
        alert.priority
        or _first(raw.get("risk_score"))
    )

    live_macros = rd.get("macros")
    macro_definitions = (
        live_macros
        if isinstance(live_macros, list)
        else existing_rule.get("macro_definitions") or []
    )

    existing_alert_fields = existing_payload.get("alert_fields")
    existing_annotations = existing_payload.get("annotations")
    existing_time_window = existing_payload.get("time_window")

    payload = {
        "alert_id": existing_payload.get("alert_id") or str(alert.id),
        "alert_time": _iso(alert_epoch),
        "event_time": _iso(event_epoch),
        "event_time_source": event_source,
        "date_context": _date_context(event_epoch),
        "rule_name": search_name,
        "severity": alert.severity,
        "finding_count": _first(raw.get("count") or raw.get("finding_count")),
        "risk_score": risk_score,
        "risk_object": _first(raw.get("risk_object") or raw.get("entity")),
        "risk_object_type": _first(raw.get("risk_object_type") or raw.get("entity_type")),
        "entity": _first(
            raw.get("entity")
            or raw.get("dvc")
            or dest_ip
            or src_ip
            or (alert.affected_hosts or [None])[0]
        ),
        "entity_type": _first(raw.get("entity_type"))
        or ("ip" if (src_ip or dest_ip) else None),
        "src_ip": src_ip,
        "dest_ip": dest_ip,
        "detection_type": _first(raw.get("detection_type")),
        "security_domain": _first(raw.get("orig_security_domain") or raw.get("security_domain")),
        "investigation_type": _first(raw.get("investigation_type")),
        "time_window": existing_time_window if isinstance(existing_time_window, dict) else window,
        "annotations": _normalize_annotations(
            existing_annotations if isinstance(existing_annotations, dict) else annotations
        ),
        "rule": {
            "title": resolved_title or existing_rule.get("title") or None,
            "title_template": title_template,
            "description": description,
            "description_template": description_template,
            "risk_message": _first(raw.get("risk_message")),
            "next_steps": _first(raw.get("next_steps")),
            "spl": effective_spl,
            "spl_caveat": (
                "Saved-search definition fetched via REST; *_filter macros not applied."
                if live_spl else
                "Not available — rule definition could not be fetched from Splunk."
                if not effective_spl else
                "Saved-search definition preserved from the existing payload."
            ),
            "macro_definitions": macro_definitions,
            "macro_definitions_caveat": (
                "Definitions from conf-macros. category=filter with is_active_filter=yes means "
                "an allowlist is active."
            ),
        },
        "investigation_hint": contributing,
        "alert_fields": existing_alert_fields if isinstance(existing_alert_fields, dict) else alert_fields,
        "_meta": {
            "mode": "enriched_from_api",
            "caveats": caveats,
        },
    }

    return payload


def _payload_value_missing(value: Any) -> bool:
    return value is None or value == "" or value == [] or value == {}


def _merge_connector_payload(
    enriched: dict[str, Any],
    canonical: dict[str, Any],
) -> dict[str, Any]:
    """Merge connector-owned fields without discarding live rule metadata.

    Canonical-owned time fields (``alert_time``, ``event_time``,
    ``event_time_source``, ``date_context``, and ``time_window``) win over
    the API UTC reconstruction when present and non-empty. Live rule
    precedence for ``rule`` fields is retained: canonical rule values only
    fill gaps left by the API-built payload (typically the persisted live
    rule fetched via REST).
    """
    merged = copy.deepcopy(enriched)
    nested_keys = {"rule", "alert_fields", "annotations", "time_window", "_meta"}
    # Canonical connector owns these timestamp fields; its timezone-aware
    # values replace the API UTC reconstruction whenever present.
    canonical_override_keys = {
        "alert_time",
        "event_time",
        "event_time_source",
        "date_context",
    }

    for key, value in canonical.items():
        if key in nested_keys:
            continue
        if key in canonical_override_keys:
            if not _payload_value_missing(value):
                merged[key] = copy.deepcopy(value)
            continue
        if _payload_value_missing(merged.get(key)) and not _payload_value_missing(value):
            merged[key] = copy.deepcopy(value)

    enriched_rule = enriched.get("rule")
    enriched_rule = enriched_rule if isinstance(enriched_rule, dict) else {}
    canonical_rule = canonical.get("rule")
    canonical_rule = canonical_rule if isinstance(canonical_rule, dict) else {}
    rule = copy.deepcopy(enriched_rule)
    filled_rule_keys: set[str] = set()
    for key, value in canonical_rule.items():
        if _payload_value_missing(rule.get(key)) and not _payload_value_missing(value):
            rule[key] = copy.deepcopy(value)
            filled_rule_keys.add(key)
    if "spl" in filled_rule_keys:
        # The API-built caveat says the SPL is unavailable.  Once canonical
        # SPL fills the gap, keep the caveat consistent with it.
        canonical_spl_caveat = canonical_rule.get("spl_caveat")
        if not _payload_value_missing(canonical_spl_caveat):
            rule["spl_caveat"] = copy.deepcopy(canonical_spl_caveat)
        else:
            rule["spl_caveat"] = (
                "Saved-search definition resolved from the connector rule-context cache; "
                "*_filter macros not applied."
            )
    if rule or "rule" in merged:
        merged["rule"] = rule

    enriched_fields = enriched.get("alert_fields")
    enriched_fields = enriched_fields if isinstance(enriched_fields, dict) else {}
    canonical_fields = canonical.get("alert_fields")
    canonical_fields = canonical_fields if isinstance(canonical_fields, dict) else {}
    if enriched_fields or canonical_fields:
        alert_fields = copy.deepcopy(enriched_fields)
        alert_fields.update(copy.deepcopy(canonical_fields))
        merged["alert_fields"] = alert_fields

    for key in ("annotations", "time_window"):
        enriched_value = enriched.get(key)
        enriched_value = enriched_value if isinstance(enriched_value, dict) else {}
        canonical_value = canonical.get(key)
        canonical_value = canonical_value if isinstance(canonical_value, dict) else {}
        value = copy.deepcopy(enriched_value)
        for nested_key, nested_value in canonical_value.items():
            current = value.get(nested_key)
            if key == "time_window":
                # Canonical time window replaces the API reconstruction
                # field-by-field whenever the canonical value is present.
                if not _payload_value_missing(nested_value):
                    value[nested_key] = copy.deepcopy(nested_value)
            elif _payload_value_missing(current) and not _payload_value_missing(nested_value):
                value[nested_key] = copy.deepcopy(nested_value)
        if key == "time_window" and value.get("source") == "unknown":
            canonical_source = canonical_value.get("source")
            if canonical_source not in (None, "", "unknown"):
                value["source"] = canonical_source
        if value or key in merged:
            merged[key] = value

    enriched_meta = enriched.get("_meta")
    enriched_meta = enriched_meta if isinstance(enriched_meta, dict) else {}
    canonical_meta = canonical.get("_meta")
    canonical_meta = canonical_meta if isinstance(canonical_meta, dict) else {}
    meta = copy.deepcopy(enriched_meta)
    for key, value in canonical_meta.items():
        if key != "caveats" and _payload_value_missing(meta.get(key)):
            meta[key] = copy.deepcopy(value)
    caveats: list[str] = []
    for source in (enriched_meta.get("caveats"), canonical_meta.get("caveats")):
        if not isinstance(source, list):
            continue
        for caveat in source:
            text = str(caveat)
            if text and text not in caveats:
                caveats.append(text)
    if not _payload_value_missing(rule.get("spl")):
        caveats = [value for value in caveats if value != "rule_spl_unavailable"]
    time_window = merged.get("time_window")
    if isinstance(time_window, dict) and (
        not _payload_value_missing(time_window.get("earliest"))
        or not _payload_value_missing(time_window.get("latest"))
    ):
        caveats = [value for value in caveats if value != "time_window_unavailable"]
    if caveats or "caveats" in meta:
        meta["caveats"] = caveats
    if meta or "_meta" in merged:
        merged["_meta"] = meta

    merged_annotations = merged.get("annotations")
    if isinstance(merged_annotations, dict):
        merged["annotations"] = _normalize_annotations(merged_annotations)

    return merged


def _needs_splunk_rule_refresh(payload: Any) -> bool:
    """Return whether an existing Splunk payload lacks its live rule SPL."""
    value = payload
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (TypeError, ValueError, json.JSONDecodeError):
            return True
    if not isinstance(value, dict):
        return True
    rule = value.get("rule")
    if not isinstance(rule, dict):
        return True
    spl = rule.get("spl")
    return not isinstance(spl, str) or not spl.strip()


# ── Connector credential lookup ───────────────────────────────────────────────


async def _get_splunk_connector(
    db: AsyncSession,
    tenant_id: uuid.UUID,
    connector_id: uuid.UUID | None,
) -> tuple[Connector | None, dict[str, Any]]:
    """Return the connector row + decrypted auth_config."""
    query = select(Connector).where(
        Connector.tenant_id == tenant_id,
        Connector.connector_type == "splunk",
        Connector.is_enabled == True,  # noqa: E712
    )
    if connector_id:
        query = query.where(Connector.id == connector_id)
    query = query.limit(1)

    row = (await db.execute(query)).scalar_one_or_none()
    if row is None:
        return None, {}

    try:
        vault = CredentialVault()
        decrypted = vault.decrypt_dict(row.auth_config)
    except Exception:  # noqa: BLE001
        decrypted = row.auth_config

    return row, decrypted


# ── Public entry point ────────────────────────────────────────────────────────


async def enrich_alert_llm_payload(
    db: AsyncSession,
    *,
    alert_id: uuid.UUID,
    tenant_id: uuid.UUID,
    connector_id: uuid.UUID | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Enrich one alert with a full ``llm_payload``.

    Returns a result dict describing what happened:
        ``status``       — "ok" | "skipped" | "error"
        ``source``       — "splunk_rest" | "alert_fields" | "already_present"
        ``llm_payload``  — the built payload dict, or None if skipped
        ``caveats``      — list of advisory strings
    """
    alert_row = (
        await db.execute(
            select(Alert).where(Alert.id == alert_id, Alert.tenant_id == tenant_id)
        )
    ).scalar_one_or_none()
    if alert_row is None:
        return {"status": "error", "source": None, "llm_payload": None, "caveats": ["alert_not_found"]}

    if alert_row.llm_payload and not force:
        is_splunk = str(getattr(alert_row, "connector_type", "") or "").lower() == "splunk"
        if not is_splunk or not _needs_splunk_rule_refresh(alert_row.llm_payload):
            return {
                "status": "skipped",
                "source": "already_present",
                "llm_payload": alert_row.llm_payload,
                "caveats": [],
            }

    # Simple/custom alerts never trigger a per-alert live Splunk REST
    # lookup from the API. The payload is built from the alert fields (and
    # any rule already preserved on the existing payload), then merged with
    # the connector canonical payload below. That request carries the
    # tenant/connector/rule scope so the connectors service can resolve
    # the rule through its tenant-scoped RuleContextTtlLru (at most one
    # scoped database batch per canonical request).
    rule_details: dict[str, Any] = {}
    source = "alert_fields"

    payload = build_llm_payload(alert_row, rule_details)
    stash = _unwrap_splunk_stash(
        alert_row.raw_event if isinstance(alert_row.raw_event, dict) else {}
    )
    if stash:
        connectors_url = str(getattr(settings, "CONNECTORS_SERVICE_URL", "") or "").rstrip("/")
        if connectors_url:
            # Resolve the actual connector scope without any credential or
            # live Splunk access: prefer the explicit caller scope, then
            # the connector recorded on the alert itself.
            resolved_connector_id = connector_id or getattr(alert_row, "connector_id", None)
            if resolved_connector_id is None and str(getattr(alert_row, "connector_type", "") or "").lower() == "splunk":
                connector, _auth_config = await _get_splunk_connector(db, tenant_id, None)
                if connector is not None:
                    resolved_connector_id = connector.id
            rule_name = str(
                getattr(alert_row, "rule_name", None)
                or stash.get("search_name")
                or stash.get("source")
                or ""
            ).strip()
            canonical_request: dict[str, Any] = {"row": stash, "query_mode": "custom"}
            if resolved_connector_id is not None:
                canonical_request["tenant_id"] = str(tenant_id)
                canonical_request["connector_id"] = str(resolved_connector_id)
                if rule_name:
                    canonical_request["rule_name"] = rule_name
            try:
                async with httpx.AsyncClient(timeout=15.0) as client:
                    response = await client.post(
                        f"{connectors_url}/api/v1/connectors/splunk/build-llm-payload",
                        json=canonical_request,
                    )
                    response.raise_for_status()
                    canonical = response.json()
                    if isinstance(canonical, dict) and isinstance(canonical.get("alert_fields"), dict):
                        payload = _merge_connector_payload(payload, canonical)
                        canonical_rule = canonical.get("rule")
                        canonical_rule = canonical_rule if isinstance(canonical_rule, dict) else {}
                        if not _payload_value_missing(canonical_rule.get("spl")):
                            source = "splunk_rest"
            except Exception:
                logger.warning(
                    "splunk_enrichment.canonical_payload_failed alert=%s",
                    _safe(str(alert_id)),
                )

    # Persist to the alert row.
    try:
        await db.execute(
            update(Alert)
            .where(Alert.id == alert_id, Alert.tenant_id == tenant_id)
            .values(llm_payload=payload, updated_at=datetime.now(UTC))
        )
        await db.commit()
    except Exception:  # noqa: BLE001
        await db.rollback()
        logger.error("splunk_enrichment.db_write_failed alert=%s", _safe(str(alert_id)), exc_info=True)
        return {"status": "error", "source": source, "llm_payload": payload, "caveats": ["db_write_failed"]}

    # Record in the Runbook ledger.
    caveats = payload.get("_meta", {}).get("caveats", [])
    summary = (
        f"LLM payload built from {'Splunk REST API' if source == 'splunk_rest' else 'alert fields'}."
        + (f" Caveats: {', '.join(caveats[:3])}" if caveats else "")
    )
    try:
        await record_event(
            db,
            tenant_id=tenant_id,
            subject_type="alert",
            subject_id=alert_id,
            stage="enrich",
            kind="llm_payload",
            actor_type="system",
            actor_label="splunk-enrichment",
            summary=summary[:1000],
            status="executed",
            output={"source": source, "caveats": caveats},
        )
    except Exception:  # noqa: BLE001
        pass  # ledger is best-effort

    return {"status": "ok", "source": source, "llm_payload": payload, "caveats": caveats}
