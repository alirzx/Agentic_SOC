"""
Splunk connector.
Runs saved searches, custom SPL, or fetches notable events from Splunk SIEM.
Supports Bearer token or Basic (username/password) auth.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import re
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

import httpx
import structlog

from app.connectors.base import BaseConnector, Capability, ConnectorSchema, Field
from app.federated.query import UnifiedQuery
from app.federated.translators import to_spl

logger = structlog.get_logger()

# Page size for the results endpoint. ``head 100`` / ``count=100`` used to cap a
# poll at 100 notables and silently drop the rest (#529); we now page through
# every result. _MAX_PAGES bounds a single poll so a misconfigured saved search
# can't spin forever.
_DEFAULT_PAGE_SIZE = 500
_MAX_PAGES = 200
_JOB_POLL_ATTEMPTS = 30
_JOB_POLL_INTERVAL_S = 2.0
# Inclusive Splunk earliest_time re-returns the watermark row; keep a rolling
# set of accepted external ids so overlapping polls never re-count as ingested.
_CHECKPOINT_SEEN_CAP = 5_000
# After a long outage, resuming from the raw checkpoint timestamp can ask
# Splunk for days of notables in one job → timeout → unhealthy forever.
# Cap each poll's catch-up window; ``seen`` still dedupes overlap.
_MAX_CATCHUP_SECONDS = int(os.getenv("AISOC_SPLUNK_MAX_CATCHUP_SECONDS", str(6 * 3600)))
_SEVERITY_BY_URGENCY = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "informational": "info",
    "info": "info",
    # Enterprise Security notable param.severity is often 1–5.
    "1": "info",
    "2": "low",
    "3": "medium",
    "4": "high",
    "5": "critical",
}

# Splunk notable index with comprehensive extraction and LLM-ready payload.
# Time window is applied via ``earliest_time`` / poll cadence — do not embed
# ``earliest=`` in the SPL (it fights the connector's lookback).
_DEFAULT_INDEX = "notable"
_MISSION_CONTROL_PIPELINE = r"""
| eval notable_raw=_raw
| eval rule_specific_json=json_object()
| foreach *
    [ eval rule_specific_json=if(
        isnotnull('<<FIELD>>')
        AND NOT match("<<FIELD>>", "^(_.*|date_.*|extracted_source|extracted_linecount|linecount|extracted_eventtype|extracted_host|extracted_index|extracted_splunk_server|eventtype_color|extracted_sourcetype|bkt|cd|indextime|serial|si|punct|splunk_server|info_min_time|info_max_time|info_search_time|orig_action_name|orig_index|orig_rid|orig_rule_description|orig_rule_title|orig_investigation_type|orig_security_domain|orig_sid|orig_time|orig_queue_id|annotations.*|risk_.*|all_risk_objects|tag.*|source_guid|source_event_id|source|sourceType|sourcetype|host|index|time|raw|splunk_server|timeendpos|timestartpos|eventtype|search_name|rule_.*|notable_.*|event_id|event_hash|contributing_events_search|entity|entity_type|normalized_risk_object|severity|urgency|status|status_label|owner|disposition|detection_type|security_domain|threat_object|threat_object_type|rule_specific_json)$"),
        json_set_exact(rule_specific_json, "<<FIELD>>", '<<FIELD>>'),
        rule_specific_json) ]
| eval search_name=coalesce(search_name, source)
| eval notable_id=coalesce(source_guid, source_event_id, event_id, if(isnotnull(orig_sid) AND isnotnull(orig_rid), orig_sid . "@@" . orig_rid, null()))
| join type=left search_name
    [ | rest splunk_server=local count=0 /servicesNS/-/-/saved/searches
    | search action.correlationsearch.enabled=1
    | rename title as search_name, search as rule_spl, description as rule_description_rest,
             "action.notable.param.rule_title" as title_template_rest,
             "action.notable.param.rule_description" as description_template_rest,
             "dispatch.earliest_time" as rule_earliest,
             "dispatch.latest_time" as rule_latest
    | dedup search_name
    | fields search_name rule_spl rule_description_rest title_template_rest description_template_rest rule_earliest rule_latest ]
| eval title_template_raw=coalesce(title_template_rest, orig_rule_title, rule_title)
| eval description_template_raw=coalesce(description_template_rest, orig_rule_description, rule_description, rule_description_rest)
| eval rule_title=title_template_raw
| eval rule_description=description_template_raw
| expandtoken rule_title, rule_description
| eval annotations=mvdedup(annotations)
| fields - _raw _bkt _cd _indextime _kv _serial _si _meta date_* punct
| mvexpand annotations
| rename annotations as _blob
| eval _j_attack_raw = json_extract(_blob, "mitre_attack"),
       _j_story_raw = json_extract(_blob, "analytic_story"),
       _j_cve_raw = json_extract(_blob, "cve"),
       _j_cis20_raw = json_extract(_blob, "cis20"),
       _j_ds_raw = json_extract(_blob, "data_source"),
       _j_kc_raw = json_extract(_blob, "kill_chain_phases"),
       _j_nist_raw = json_extract(_blob, "nist"),
       _j_type_raw = json_extract(_blob, "type"),
       _j_tlist_raw = json_extract(_blob, "type_list")
| eval _j_attack = if(match(_j_attack_raw, "^\["), json_array_to_mv(_j_attack_raw), _j_attack_raw),
       _j_story = if(match(_j_story_raw, "^\["), json_array_to_mv(_j_story_raw), _j_story_raw),
       _j_cve = if(match(_j_cve_raw, "^\["), json_array_to_mv(_j_cve_raw), _j_cve_raw),
       _j_cis20 = if(match(_j_cis20_raw, "^\["), json_array_to_mv(_j_cis20_raw), _j_cis20_raw),
       _j_ds = if(match(_j_ds_raw, "^\["), json_array_to_mv(_j_ds_raw), _j_ds_raw),
       _j_kc = if(match(_j_kc_raw, "^\["), json_array_to_mv(_j_kc_raw), _j_kc_raw),
       _j_nist = if(match(_j_nist_raw, "^\["), json_array_to_mv(_j_nist_raw), _j_nist_raw),
       _j_type = _j_type_raw,
       _j_tlist = if(match(_j_tlist_raw, "^\["), json_array_to_mv(_j_tlist_raw), _j_tlist_raw)
| fields - _j_*_raw
| stats values(_j_attack) as _j_attack values(_j_story) as _j_story values(_j_cve) as _j_cve
        values(_j_cis20) as _j_cis20 values(_j_ds) as _j_ds values(_j_kc) as _j_kc
        values(_j_nist) as _j_nist values(_j_type) as _j_type values(_j_tlist) as _j_tlist
        first(search_name) as search_name first(severity) as severity first(risk_score) as risk_score
        first(risk_object) as risk_object first(risk_object_type) as risk_object_type
        first(detection_type) as detection_type first(security_domain) as security_domain
        first(orig_security_domain) as orig_security_domain
        first(rule_title) as rule_title
        first(title_template_raw) as title_template_raw
        first(rule_description) as rule_description
        first(description_template_raw) as description_template_raw
        first(rule_spl) as rule_spl first(info_min_time) as info_min_time
        first(info_max_time) as info_max_time first(info_search_time) as info_search_time
        first(rule_earliest) as rule_earliest first(rule_latest) as rule_latest
        first(contributing_events_search) as contributing_events_search first(notable_raw) as notable_raw
        first(rule_specific_json) as rule_specific_json first(_time) as _time first(status) as status
        first(owner) as owner first(urgency) as urgency first(disposition) as disposition
        first(status_label) as status_label first(rule_id) as rule_id first(count) as finding_count
        first(risk_message) as risk_message first(entity) as entity first(entity_type) as entity_type
        first(next_steps) as next_steps first(investigation_type) as investigation_type
        first(source_guid) as source_guid first(source_event_id) as source_event_id
        first(detection_id) as detection_id first(orig_sid) as orig_sid first(orig_rid) as orig_rid
        first(event_id) as event_id first(host) as host
        first(orig_index) as orig_index
        by notable_id
| eval annotation_mitre_attack = mvdedup(_j_attack), annotation_analytic_story = mvdedup(_j_story),
       annotation_cve = mvdedup(_j_cve), annotation_cis20 = mvdedup(_j_cis20),
       annotation_data_source = mvdedup(_j_ds), annotation_kill_chain_phases = mvdedup(_j_kc),
       annotation_nist = mvdedup(_j_nist), annotation_type = mvdedup(_j_type),
       annotation_type_list = mvdedup(_j_tlist)
| fields - _j_*
| eval annotations_obj = json_object(
       "mitre_attack", annotation_mitre_attack, "analytic_story", annotation_analytic_story,
       "cve", annotation_cve, "cis20", annotation_cis20, "data_source", annotation_data_source,
       "kill_chain_phases", annotation_kill_chain_phases, "nist", annotation_nist,
       "type", annotation_type, "type_list", annotation_type_list)
| eval _phase="main"
| appendpipe
    [ | where isnotnull(rule_spl) AND rule_spl!=""
    | eval _phase="macros"
    | rex field=rule_spl max_match=0 "`(?<macro_ref>[a-zA-Z0-9_]+)(?:`|\()"
    | eval macro_ref=mvdedup(macro_ref)
    | eval macro_ref=mvfilter(NOT match(macro_ref, "^(security_content_summariesonly|security_content_ctime|drop_dm_object_name|get_correlations|get_risk_severity|summariesonly|notable|risk_notable|get_event_id|get_rule_id|detectable_name|uptime2string|convert_to_epoch|isnum)$"))
    | mvexpand macro_ref
    | where isnotnull(macro_ref) AND macro_ref!=""
    | join type=left macro_ref
        [ | rest splunk_server=local count=0 /servicesNS/-/-/configs/conf-macros
        | rename title as macro_ref, definition as macro_definition, description as macro_description
        | fields macro_ref macro_definition macro_description ]
    | eval macro_definition=coalesce(macro_definition, "(not found)")
    | eval macro_category=case(
        match(macro_ref, "_filter$"), "filter",
        match(macro_ref, "^(sysmon|win_eventlog|linux_.*|macos_.*|.*_index)$"), "data_source",
        match(macro_ref, "^process_.*$"), "process_match",
        match(macro_definition, "^[0-9.]+$"), "config",
        true(), "other")
    | eval macro_is_active_filter=if(macro_category="filter" AND macro_definition!="search *" AND macro_definition!="(not found)" AND macro_definition!="", "yes", "no")
    | eval macro_entry=json_object("name", macro_ref, "category", macro_category, "is_active_filter", macro_is_active_filter, "definition", macro_definition, "description", macro_description)
    | stats values(macro_entry) as macro_entries_mv by notable_id
    | eval macro_definitions="[" . mvjoin(macro_entries_mv, ",") . "]"
    | fields notable_id macro_definitions _phase ]
| eventstats max(macro_definitions) as macro_definitions by notable_id
| where _phase="main"
| fields - _phase
| eval macro_definitions=coalesce(macro_definitions, "[]")
| eval event_epoch=strptime(json_extract(rule_specific_json, "firstTime"), "%Y-%m-%dT%H:%M:%S")
| eval _has_net_entity=if(
    isnotnull(json_extract(rule_specific_json, "src"))
    OR isnotnull(json_extract(rule_specific_json, "src_ip"))
    OR isnotnull(json_extract(rule_specific_json, "dest"))
    OR isnotnull(json_extract(rule_specific_json, "dest_ip"))
    OR isnotnull(json_extract(rule_specific_json, "client_ip")),
    "1", "0")
| eval event_time_source=case(
    isnotnull(event_epoch), "first_event",
    _has_net_entity="1" AND isnotnull(_time), "first_event",
    true(), "alert_time_fallback")
| eval event_epoch=coalesce(event_epoch, _time)
| fields - _has_net_entity
| eval _wday=strftime(event_epoch, "%A"), _hour=tonumber(strftime(event_epoch, "%H"))
| eval is_business_hours=case(
    event_time_source!="first_event", "unknown",
    _hour>=8 AND _hour<18 AND match(_wday, "^(Saturday|Sunday|Monday|Tuesday|Wednesday)$"), "yes",
    true(), "no")
| fields - _wday _hour
| eval _ist=tonumber(info_search_time)
| eval _imin=tonumber(info_min_time), _imax=tonumber(info_max_time)
| eval window_source=case(
    _imin>0 AND _imax>0, "notable_info",
    isnotnull(rule_earliest) AND isnotnull(_ist), "saved_search_dispatch",
    true(), "unknown")
| eval window_earliest=case(
    _imin>0, _imin,
    window_source="saved_search_dispatch", relative_time(_ist, rule_earliest),
    true(), null())
| eval window_latest=case(
    _imax>0, _imax,
    window_source="saved_search_dispatch" AND isnotnull(rule_latest), relative_time(_ist, rule_latest),
    true(), null())
| eval llm_payload=json_object(
    "alert_id", notable_id,
    "alert_time", strftime(_time, "%Y-%m-%dT%H:%M:%S%z"),
    "detected_at", strftime(_time, "%Y-%m-%dT%H:%M:%S%z"),
    "detected_at_source", "scheduled_search",
    "event_time", strftime(event_epoch, "%Y-%m-%dT%H:%M:%S%z"),
    "event_time_source", event_time_source,
    "date_context", json_object("wday", strftime(event_epoch, "%A"), "hour", tonumber(strftime(event_epoch, "%H")), "is_business_hours", is_business_hours),
    "rule_name", search_name,
    "severity", severity,
    "finding_count", finding_count,
    "risk_score", risk_score,
    "risk_object", risk_object,
    "risk_object_type", risk_object_type,
    "entity", entity,
    "entity_type", entity_type,
    "detection_type", detection_type,
    "security_domain", coalesce(orig_security_domain, security_domain),
    "investigation_type", investigation_type,
    "time_window", json_object(
        "earliest", strftime(window_earliest, "%Y-%m-%dT%H:%M:%S%z"),
        "latest", strftime(window_latest, "%Y-%m-%dT%H:%M:%S%z"),
        "search_time", strftime(_ist, "%Y-%m-%dT%H:%M:%S%z"),
        "source", window_source),
    "annotations", json(annotations_obj),
    "rule", json_object(
        "title", rule_title,
        "title_template", title_template_raw,
        "description", rule_description,
        "description_template", description_template_raw,
        "risk_message", risk_message,
        "next_steps", next_steps,
        "spl", rule_spl,
        "spl_caveat", "Current saved-search definition; macros *_filter not expanded.",
        "macro_definitions", json(macro_definitions),
        "macro_definitions_caveat", "Current definitions from conf-macros. category=filter with is_active_filter=yes means an allowlist is active. category=data_source shows detection scope. category=process_match shows exact process matching. category=config shows threshold values."),
    "investigation_hint", contributing_events_search,
    "alert_fields", json(rule_specific_json))
| eval analyst_labels=json_object("status", status, "status_label", status_label, "owner", owner, "urgency", urgency, "disposition", disposition)
| eval orig_rule_title=coalesce(title_template_raw, search_name),
       orig_rule_description=coalesce(description_template_raw, rule_description),
       annotations=json(annotations_obj),
       annotations_mitre_attack=mvdedup(annotation_mitre_attack),
       annotations_analytic_story=mvdedup(annotation_analytic_story),
       annotations_kill_chain_phases=mvdedup(annotation_kill_chain_phases),
       annotations_cve=mvdedup(annotation_cve),
       annotations_data_source=mvdedup(annotation_data_source),
       annotations_cis20=mvdedup(annotation_cis20),
       annotations_nist=mvdedup(annotation_nist),
       annotations_type=mvdedup(annotation_type),
       annotations_type_list=mvdedup(annotation_type_list)
| table _time event_epoch event_time_source notable_id orig_index source_guid source_event_id detection_id
        orig_sid orig_rid event_id rule_id search_name orig_rule_title orig_rule_description
        severity urgency status owner disposition detection_type security_domain entity entity_type
        risk_object risk_object_type risk_score annotations annotations_mitre_attack
        annotations_analytic_story annotations_kill_chain_phases annotations_cve annotations_data_source
        annotations_cis20 annotations_nist annotations_type annotations_type_list
        llm_payload analyst_labels notable_raw
| sort 0 - _time
"""

_DEFAULT_NOTABLE_SPL = f"search index={_DEFAULT_INDEX} {_MISSION_CONTROL_PIPELINE}"

# Low-memory notable projection.
#
# The Mission Control pipeline above is the best payload the platform can build,
# but it is expensive: ``| foreach *`` touches every field of every row, and the
# ``| rest`` joins pull the saved-search + macro catalogs on each poll. On
# instances holding tens of thousands of notables in the window Splunk answers
# with a memory error and the poll returns nothing at all.
#
# This query is the fallback for exactly those instances. It is deliberately
# dumb — one projection, no joins, no expansion — and the LLM payload is built
# in Python from the returned columns instead (``_build_llm_payload``), with the
# fidelity it lost recorded in ``_meta.caveats`` and surfaced on the Runbook.
_SIMPLE_NOTABLE_SPL = "search index=notable | table _time _raw"

# ``pipeline`` — always the full Mission Control pipeline (default, unchanged
#               behaviour for every existing connector instance).
# ``auto``     — cheap preflight count; fall to the simple query above the
#               configured notable threshold.
# ``simple``   — always the simple query.
_QUERY_MODES = ("pipeline", "simple", "auto")
_DEFAULT_PIPELINE_MAX_NOTABLES = 20_000

#: Fields that name the machine an **event** happened on, in the order the
#: canonical alert should prefer them. ``host`` is deliberately absent: on a
#: Splunk notable ``host`` is index/search-head metadata, not victim identity.
_EVENT_HOST_FIELDS: tuple[str, ...] = ("dvc", "dest", "dest_nt_host", "Computer", "hostname")

_PLACEHOLDER_VALUES: frozenset[str] = frozenset(
    {"", "-", "_", "n/a", "na", "none", "null", "unknown", "unspecified", "attacker", "victim"}
)


def _scalar_text(value: Any) -> str | None:
    """First scalar of a possibly-multivalued Splunk field, trimmed."""
    scalar = _first_scalar(value)
    if scalar is None:
        return None
    text = str(scalar).strip()
    return text or None


def _expand_splunk_tokens(template: str | None, row: dict[str, Any]) -> str | None:
    """Expand $field$ tokens the same way the full pipeline expandtoken does."""
    if not isinstance(template, str) or not template:
        return template

    def _replace(match: re.Match[str]) -> str:
        field = match.group(1)
        value = _scalar_text(row.get(field))
        return value if value is not None else match.group(0)

    return re.sub(r"\$([A-Za-z_][A-Za-z0-9_.]*)\$", _replace, template)


def _event_host(row: dict[str, Any]) -> tuple[str | None, str | None]:
    """Return ``(field, value)`` for the host the event happened on."""
    for field in _EVENT_HOST_FIELDS:
        text = _scalar_text(row.get(field))
        if text is not None and text.lower() not in _PLACEHOLDER_VALUES:
            return field, text
    return None, None


def _as_ip(value: Any) -> str | None:
    """Return a canonical IP or ``None`` when the field contains a hostname."""
    text = _scalar_text(value)
    if text is None:
        return None
    candidate = text.strip("[]")
    if candidate.lower().startswith("::ffff:"):
        candidate = candidate[7:]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


# Fields the notable pipeline never puts into ``rule_specific_json`` — the Python
# payload builder applies the same exclusion so both modes agree on what counts
# as a rule-specific alert field.
#
# HUMAN-APPROVAL GUARD: never add, remove, or infer entries in this list based
# on AI/agent reasoning alone. These names identify platform-owned Splunk notable
# metadata. A field can be rule-specific in one correlation search and metadata
# in another (for example, src_ip is not universally fixed), so unverified edits
# can silently corrupt alert_fields. Every change requires explicit user review.
_ALERT_FIELD_EXCLUDE_RE = re.compile(
    r"^(_.*|date_.*"
    r"|extracted_source|extracted_linecount|linecount|extracted_eventtype|extracted_host"
    r"|extracted_index|extracted_splunk_server|eventtype_color|extracted_sourcetype"
    r"|bkt|cd|indextime|serial|si|punct|splunk_server"
    r"|info_min_time|info_max_time|info_search_time"
    r"|orig_action_name|orig_index|orig_rid|orig_rule_description|orig_rule_title"
    r"|orig_investigation_type|orig_security_domain|orig_sid|orig_time|orig_queue_id"
    r"|annotations.*|risk_.*|all_risk_objects|tag.*"
    r"|source_guid|source_event_id|source|sourceType|sourcetype"
    r"|host|index|time|raw|splunk_server|timeendpos|timestartpos|eventtype|search_name|rule_.*|notable_.*"
    r"|event_id|event_hash|contributing_events_search|entity|entity_type|normalized_risk_object"
    r"|severity|urgency|status|status_label|owner|disposition|detection_type|security_domain"
    r"|threat_object|threat_object_type|rule_specific_json|llm_payload|runbook_provenance)$"
)

# Annotations the payload carries, keyed by the flattened ``annotations_*``
# column name the pipeline emits.
_ANNOTATION_FIELDS: dict[str, str] = {
    "mitre_attack": "annotations_mitre_attack",
    "analytic_story": "annotations_analytic_story",
    "kill_chain_phases": "annotations_kill_chain_phases",
    "cve": "annotations_cve",
    "cis20": "annotations_cis20",
    "nist": "annotations_nist",
    "data_source": "annotations_data_source",
    "type": "annotations_type",
    "type_list": "annotations_type_list",
}
_ANNOTATION_ARRAY_FIELDS: frozenset[str] = frozenset({
    "mitre_attack",
    "analytic_story",
    "kill_chain_phases",
    "cve",
    "data_source",
})
_MITRE_TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)

# Default scheduler cadence for Splunk (30 minutes).
_DEFAULT_POLL_INTERVAL_SECONDS = 1800


def _first_scalar(value: Any) -> Any:
    """Unwrap Splunk multivalue fields (list/tuple) to the first non-empty item."""
    if isinstance(value, (list, tuple)):
        for item in value:
            if item is None:
                continue
            if isinstance(item, str) and not item.strip():
                continue
            return item
        return None
    return value


_NUMERIC_ALERT_FIELDS = frozenset({
    "count",
    "finding_count",
    "dest_port",
    "src_port",
    "risk_score",
})


def _canonical_scalar(field_name: str, value: Any) -> Any:
    """Normalize known numeric Splunk fields without guessing about arbitrary text."""
    scalar = _first_scalar(value)
    if scalar is None:
        return None
    if field_name not in _NUMERIC_ALERT_FIELDS:
        return scalar
    if isinstance(scalar, (int, float, bool)):
        return scalar
    text = str(scalar).strip()
    try:
        if re.fullmatch(r"[-+]?\d+", text):
            return int(text)
        if re.fullmatch(r"[-+]?(?:\d+\.\d*|\.\d+)(?:[eE][-+]?\d+)?", text):
            return float(text)
    except (TypeError, ValueError, OverflowError):
        return scalar
    return scalar


def _map_severity(raw: Any) -> str:
    key = str(raw if raw is not None else "medium").strip().lower()
    return _SEVERITY_BY_URGENCY.get(key, "medium")


def _coerce_bool(value: Any, default: bool = False) -> bool:
    """Accept real bools and common form/JSON string encodings."""
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off", ""}:
        return False
    return default


def _normalize_custom_spl(custom: str) -> str:
    """Prepare SPL for ``/services/search/jobs``.

    Generating commands (``| rest``, ``| inputlookup``, …) must not be
    prefixed with ``search``. Ad-hoc event searches without a leading
    ``search`` keyword still need it.
    """
    stripped = custom.strip()
    if not stripped:
        return stripped
    lower = stripped.lower()
    if lower.startswith("search ") or lower.startswith("|"):
        return stripped
    return f"search {stripped}"


_RAW_KV_RE = re.compile(r'([A-Za-z_][\w.]*)="((?:\\.|[^"\\])*)"')


def _parse_stash_raw(raw_text: str) -> dict[str, str]:
    """Extract ``key=\"value\"`` pairs from an ES notable stash ``_raw`` line."""
    if not raw_text:
        return {}
    return {
        str(key): _decode_splunk_stash_value(str(value))
        for key, value in _RAW_KV_RE.findall(raw_text)
    }


def _decode_splunk_stash_value(value: str) -> str:
    """Decode escaped quotes and backslashes in an ES notable stash value."""
    decoded = value.replace(r'\"', '"')
    while r"\\" in decoded:
        decoded = decoded.replace(r"\\", "\\")
    return decoded


def _enrich_notable_row(row: dict[str, Any]) -> dict[str, Any]:
    """Merge top-level Splunk fields with KV pairs parsed from ``_raw``."""
    merged: dict[str, Any] = dict(row)
    parsed = _parse_stash_raw(str(row.get("_raw") or ""))
    for key, value in parsed.items():
        if merged.get(key) in (None, ""):
            merged[key] = value
    return merged


def _spl_quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def mission_control_spl(
    filters: str = "",
    *,
    limit: int | None = None,
    index: str = _DEFAULT_INDEX,
) -> str:
    """Fired notables as an LLM-ready enriched payload."""
    extra = f" {filters.strip()}" if filters.strip() else ""
    spl = f"search index={index}{extra} {_MISSION_CONTROL_PIPELINE}"
    if limit is not None:
        # Insert head before the final sort to avoid processing the entire result set
        spl = spl.replace("| sort 0 - _time", f"| head {int(limit)} | sort 0 - _time")
    return spl


_MACRO_REF_RE = re.compile(r"`([a-zA-Z0-9_]+)(?:`|\()")
_MACRO_FILTER_IGNORE_RE = re.compile(
    r"^(security_content_summariesonly|security_content_ctime|drop_dm_object_name|"
    r"get_correlations|get_risk_severity|summariesonly|notable|risk_notable|"
    r"get_event_id|get_rule_id|detectable_name|uptime2string|convert_to_epoch|isnum)$"
)


_SEARCH_INDEX_RE = re.compile(r"^(\s*(?:search\s+)?index=)([^\s|]+)", re.IGNORECASE)


def _search_index(spl: str) -> str | None:
    match = _SEARCH_INDEX_RE.search(spl or "")
    return match.group(2).strip('"\'') if match else None


def _is_platform_default_spl(spl: str) -> bool:
    """True for the shipped pipeline, including an operator-changed base index.

    ``custom_search`` is pre-filled with the platform default by the connector
    schema. An index-only edit must remain mode-managed so auto mode and fallback
    can still generate the matching low-memory query.
    """
    candidate = spl or ""
    index = _search_index(candidate)
    if index:
        candidate = _SEARCH_INDEX_RE.sub(r"\1notable", candidate, count=1)
    return " ".join(candidate.split()) == " ".join(_DEFAULT_NOTABLE_SPL.split())


def _is_replaceable_notable_search(spl: str) -> bool:
    """True when the configured SPL should yield to Mission Control default.

    Honors a real operator query. Empty / whitespace falls through. Also
    replaces the truncated ``index=notable | table _time source search_name…``
    stubs that omit vendor identity fields — those make Sync look healthy
    while fusion fingerprints only on weak title/host hashes.
    """
    text = (spl or "").strip()
    if not text:
        return True
    compact = " ".join(text.lower().split())
    if compact in {"search index=notable", "index=notable"}:
        return True
    is_notable_table = compact.startswith("search index=notable | table ") or compact.startswith(
        "index=notable | table "
    )
    if not is_notable_table:
        return False
    # Keep operator tables that still project a stable notable identity.
    identity_markers = (
        "notable_id",
        "source_guid",
        "source_event_id",
        "event_id",
        "detection_id",
        "_cd",
    )
    return not any(marker in compact for marker in identity_markers)


def _mitre_techniques_from_row(row: dict[str, Any]) -> list[str]:
    """Pull MITRE technique IDs from flattened or nested notable annotations."""
    found: list[str] = []

    def _extend(value: Any) -> None:
        if value is None:
            return
        if isinstance(value, list):
            for item in value:
                _extend(item)
            return
        if isinstance(value, dict):
            for key in ("mitre_attack", "technique_id", "id", "technique"):
                if key in value:
                    _extend(value.get(key))
            return
        text = str(value).strip()
        if not text:
            return
        if text.startswith("{") or text.startswith("["):
            try:
                _extend(json.loads(text))
                return
            except (ValueError, TypeError):
                pass
        for match in _MITRE_TECH_RE.findall(text):
            tid = match.upper()
            if tid not in found:
                found.append(tid)

    for key in (
        "annotations_mitre_attack",
        "annotations.mitre_attack",
        "mitre_attack",
        "mitre",
        "signature",
    ):
        _extend(row.get(key))
    annotations = row.get("annotations")
    if isinstance(annotations, dict):
        _extend(annotations.get("mitre_attack"))
    else:
        _extend(annotations)
    return found


def _should_oneshot(spl: str) -> bool:
    """Whether to use Splunk ``exec_mode=oneshot``.

    Always ``False``: oneshot silently caps result sets (commonly ~100 rows),
    which drops the rest of a notable backfill and then advances the
    checkpoint past the missing events. Use a normal search job + paged
    ``/results`` instead (#529 follow-up).
    """
    _ = spl  # signature kept for call-site clarity / tests
    return False


def _epoch(value: Any) -> float | None:
    """Parse a Splunk epoch-seconds value; anything unparseable is ``None``."""
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _parse_datetime(value: Any) -> datetime | None:
    """Parse an epoch or ISO-8601 Splunk timestamp without guessing its timezone."""
    text = str(value).strip() if value is not None else ""
    if not text:
        return None

    epoch = _epoch(text)
    if epoch is not None:
        try:
            return datetime.fromtimestamp(epoch, tz=UTC)
        except (OverflowError, OSError, ValueError):
            return None

    normalized = text[:-1] + "+00:00" if text.upper().endswith("Z") else text
    try:
        return datetime.fromisoformat(normalized)
    except (TypeError, ValueError, OverflowError):
        return None


def _timezone_from_row(row: dict[str, Any]):
    """Infer the event timezone from an explicit offset in Splunk's timestamp fields."""
    for field in ("_time", "alert_time", "event_time", "firstTime", "lastTime"):
        value = row.get(field)
        text = str(value).strip() if value is not None else ""
        if not text:
            continue
        if _epoch(text) is not None:
            continue
        parsed = _parse_datetime(text)
        if parsed is not None and parsed.tzinfo is not None:
            return parsed.tzinfo
    return UTC


def _format_datetime(moment: datetime, timezone: Any) -> str:
    """Format a datetime with a Splunk-style compact UTC offset."""
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone)
    else:
        moment = moment.astimezone(timezone)
    return moment.replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%S%z")


def _iso(moment: float | None, timezone: Any = UTC) -> str | None:
    """Format an epoch in the supplied timezone, or ``None``."""
    if moment is None:
        return None
    try:
        return _format_datetime(datetime.fromtimestamp(moment, tz=timezone), timezone)
    except (OverflowError, OSError, ValueError):
        return None


def _date_context(moment: float | None, timezone: Any = UTC) -> dict[str, Any]:
    """Hour / weekday / business-hours context, computed in the event timezone."""
    if moment is None:
        return {}
    try:
        stamp = datetime.fromtimestamp(moment, tz=timezone)
    except (OverflowError, OSError, ValueError):
        return {}
    return {
        "hour": stamp.hour,
        "wday": stamp.strftime("%A"),
        "is_business_hours": "yes" if 8 <= stamp.hour < 18 and stamp.weekday() < 5 else "no",
    }


def _stable_external_id(row: dict[str, Any]) -> str:
    """Replay-stable notable identity for checkpoint + ingest dedup.

    Prefer vendor GUIDs. When Splunk omits them (common on agentic* stash
    rows), hash the firing identity so a 90-day re-poll of the same
    notable does not mint a new alert on every Sync.
    """
    for key in (
        "notable_id",
        "source_guid",
        "source_event_id",
        "event_id",
    ):
        value = row.get(key)
        if value not in (None, ""):
            return str(_first_scalar(value))
    orig_sid = _first_scalar(row.get("orig_sid"))
    orig_rid = _first_scalar(row.get("orig_rid"))
    if orig_sid not in (None, "") and orig_rid not in (None, ""):
        return f"{orig_sid}@@{orig_rid}"
    for key in (
        "detection_id",
        "orig_sid",
        "Notable Name",
        "notable_name",
    ):
        value = row.get(key)
        if value not in (None, ""):
            return str(_first_scalar(value))
    cd = row.get("_cd")
    if cd not in (None, ""):
        return str(cd)
    parts = [
        str(row.get("_time") or ""),
        str(row.get("search_name") or row.get("source") or ""),
        str(row.get("host") or row.get("dvc") or row.get("dest") or ""),
        str(row.get("src") or row.get("src_ip") or ""),
        str(row.get("dest_port") or ""),
        str(row.get("orig_rid") or ""),
    ]
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()
    return digest[:32]


def _time_sort_key(raw: str | None) -> float | None:
    """Normalize Splunk ``_time`` for watermark compares (ISO / epoch / Z vs offset)."""
    text = (raw or "").strip()
    if not text:
        return None
    try:
        return float(text)
    except ValueError:
        pass
    normalized = text.replace("Z", "+00:00") if text.endswith("Z") else text
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.timestamp()


class SplunkConnector(BaseConnector):
    connector_id = "splunk"
    connector_name = "Splunk SIEM"
    connector_category = "siem"
    supports_federated_search = True

    @classmethod
    def schema(cls) -> ConnectorSchema:
        return ConnectorSchema(
            connector_id=cls.connector_id,
            connector_name=cls.connector_name,
            category=cls.connector_category,
            description="Splunk Enterprise / Cloud notables via REST (token or basic auth).",
            docs_url="/docs/connectors/splunk",
            fields=[
                Field(
                    "base_url",
                    "string",
                    "Splunk URL",
                    placeholder="https://splunk.example.com:8089",
                    help_text="Management port (default 8089), not the web UI port (8000).",
                    auth=True,
                ),
                Field(
                    "token",
                    "secret",
                    "HEC / API Token (optional)",
                    required=False,
                    help_text="Bearer token. Leave blank when using username/password.",
                ),
                Field(
                    "username",
                    "string",
                    "Username",
                    required=False,
                    help_text="Basic auth username (e.g. admin). Used when token is empty.",
                    auth=True,
                ),
                Field(
                    "password",
                    "secret",
                    "Password",
                    required=False,
                    help_text="Basic auth password. Used when token is empty.",
                ),
                Field(
                    "saved_search",
                    "string",
                    "Saved Search Name",
                    required=False,
                    default="",
                    help_text="Dispatch a named saved search. Ignored when custom_search is set.",
                ),
                Field(
                    "query_mode",
                    "select",
                    "Notable query mode",
                    required=False,
                    default="pipeline",
                    options=[
                        {"value": "pipeline", "label": "Full Mission Control pipeline (default)"},
                        {"value": "auto", "label": "Auto — simple query above the notable threshold"},
                        {"value": "simple", "label": "Simple query (low-memory / high-volume instances)"},
                    ],
                    help_text=(
                        "The full pipeline enriches every notable but needs memory proportional "
                        "to the window size. Instances whose notable index returns a memory error "
                        "should use the simple query: fewer enrichments, LLM payload built in code."
                    ),
                ),
                Field(
                    "pipeline_max_notables",
                    "number",
                    "Auto-mode notable threshold",
                    required=False,
                    default=_DEFAULT_PIPELINE_MAX_NOTABLES,
                    help_text=(
                        "Only used when query_mode=auto. A cheap count runs first; above this "
                        "many notables in the window the connector uses the simple query."
                    ),
                ),
                Field(
                    "fallback_to_simple_on_failure",
                    "boolean",
                    "Fall back to the simple query on pipeline failure",
                    required=False,
                    default=False,
                    help_text=(
                        "Off by default so an existing pipeline instance never silently changes "
                        "the data it ingests. When on, a memory/timeout failure retries with the "
                        "simple query and records that on the Runbook."
                    ),
                ),
                Field(
                    "enable_rule_enrichment",
                    "boolean",
                    "Enrich rule SPL and macros",
                    required=False,
                    default=True,
                    help_text=(
                        "Simple mode only: two small REST calls fetch the rule SPL and its macro "
                        "definitions, recovering most of what the pipeline would have added."
                    ),
                ),
                Field(
                    "custom_search",
                    "textarea",
                    "Custom SPL",
                    required=False,
                    default=_DEFAULT_NOTABLE_SPL,
                    help_text=(
                        "Ad-hoc SPL posted to /services/search/jobs on every poll. "
                        "Leave blank to use a Saved Search Name or the platform default. "
                        "Use | rest … only for the ES rule catalog (definitions, not incidents)."
                    ),
                ),
                Field(
                    "earliest_time",
                    "string",
                    "Earliest time",
                    required=False,
                    default="-90d@d",
                    help_text="First-poll / backfill window (e.g. -90d@d). Later polls resume from the saved checkpoint time.",
                ),
                Field(
                    "poll_interval_seconds",
                    "number",
                    "Poll interval (seconds)",
                    required=False,
                    default=_DEFAULT_POLL_INTERVAL_SECONDS,
                    help_text="How often to pull new notables (default 1800 = 30 minutes). Duplicates are skipped.",
                ),
                Field(
                    "page_size",
                    "number",
                    "Results page size",
                    required=False,
                    default=_DEFAULT_PAGE_SIZE,
                    help_text="Number of results fetched per page. Polling pages through all results.",
                ),
                Field(
                    "ssl_verify",
                    "boolean",
                    "Verify SSL certificate",
                    required=False,
                    default=False,
                    help_text="Disable only for self-signed certificates in private deployments.",
                ),
            ],
        )

    @classmethod
    def capabilities(cls) -> tuple[Capability, ...]:
        return (
            Capability.PULL_ALERTS,
            Capability.QUERY_LOGS,
            Capability.SEARCH_SIEM,
            Capability.CREATE_NOTABLE_EVENT,
        )

    def __init__(
        self,
        base_url: str,
        token: str = "",
        username: str = "",
        password: str = "",
        saved_search: str = "",
        custom_search: str = "",
        earliest_time: str = "-90d@d",
        ssl_verify: bool = False,
        page_size: int = _DEFAULT_PAGE_SIZE,
        query_mode: str = "pipeline",
        pipeline_max_notables: int | str = _DEFAULT_PIPELINE_MAX_NOTABLES,
        fallback_to_simple_on_failure: bool = False,
        enable_rule_enrichment: bool = True,
        **_ignored: Any,
    ):
        self._base_url = base_url.rstrip("/")
        self._token = (token or "").strip()
        self._username = (username or "").strip()
        self._password = password or ""
        self._saved_search = (saved_search or "").strip()
        self._custom_search = (custom_search or "").strip()
        self._earliest_time = (earliest_time or "").strip() or "-90d@d"
        self._ssl_verify = _coerce_bool(ssl_verify, default=False)
        try:
            self._page_size = max(1, int(page_size))
        except (TypeError, ValueError):
            self._page_size = _DEFAULT_PAGE_SIZE
        self._checkpoint: dict[str, Any] | None = None
        self._next_checkpoint: dict[str, Any] | None = None

        mode = str(query_mode or "pipeline").strip().lower()
        if mode not in _QUERY_MODES:
            logger.warning("splunk.unknown_query_mode", mode=mode[:32], fallback="pipeline")
            mode = "pipeline"
        self._query_mode = mode
        try:
            self._pipeline_max_notables = max(1, int(pipeline_max_notables))
        except (TypeError, ValueError):
            self._pipeline_max_notables = _DEFAULT_PIPELINE_MAX_NOTABLES
        # Opt-in on purpose: an existing pipeline instance must keep ingesting
        # exactly what it ingests today unless an operator flips this on.
        self._fallback_to_simple = _coerce_bool(fallback_to_simple_on_failure, default=False)
        self._enable_rule_enrichment = _coerce_bool(enable_rule_enrichment, default=True)
        self._checkpoint_scope = hashlib.sha256(
            json.dumps(
                {
                    "custom_search": self._custom_search,
                    "earliest_time": self._earliest_time,
                    "query_mode": self._query_mode,
                    "saved_search": self._saved_search,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()[:24]
        self._rule_context_loader: (
            Callable[[list[str]], Awaitable[dict[str, dict[str, Any]]]] | None
        ) = None
        # Flow provenance for the current poll; attached to every normalized
        # event so the Runbook can state which mode produced the alert.
        self._poll_provenance: dict[str, Any] | None = None

    def set_checkpoint(self, checkpoint: dict[str, Any] | None) -> None:
        """Seed the poll with the last-accepted checkpoint (scheduler-owned)."""
        if not isinstance(checkpoint, dict):
            self._checkpoint = None
            return
        stored_scope = str(checkpoint.get("scope") or "")
        if stored_scope and stored_scope != self._checkpoint_scope:
            self._checkpoint = None
            return
        seen_raw = checkpoint.get("seen")
        seen: list[str] = []
        if isinstance(seen_raw, list):
            seen = [str(item) for item in seen_raw if item not in (None, "")][-_CHECKPOINT_SEEN_CAP:]
        if checkpoint.get("time") or checkpoint.get("id") or seen:
            self._checkpoint = {
                "time": str(checkpoint.get("time") or ""),
                "id": str(checkpoint.get("id") or ""),
                "seen": seen,
                "scope": stored_scope or self._checkpoint_scope,
            }
        else:
            self._checkpoint = None

    def get_checkpoint(self) -> dict[str, Any] | None:
        """Return the advanced checkpoint after a fetch, or None if unchanged."""
        return self._next_checkpoint

    def set_rule_context_loader(
        self,
        loader: Callable[[list[str]], Awaitable[dict[str, dict[str, Any]]]] | None,
    ) -> None:
        """Inject the scheduler-owned durable Splunk rule-context loader."""
        self._rule_context_loader = loader

    def _auth(self) -> tuple[str, str] | None:
        if self._username and self._password:
            return (self._username, self._password)
        return None

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if self._token and not self._auth():
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def _client_kwargs(self, *, timeout: float = 90.0) -> dict[str, Any]:
        kwargs: dict[str, Any] = {"timeout": timeout, "verify": self._ssl_verify}
        auth = self._auth()
        if auth:
            kwargs["auth"] = auth
        return kwargs

    async def test_connection(self) -> dict[str, Any]:
        if not self._token and not self._auth():
            return {
                "success": False,
                "connector": self.connector_id,
                "error": "Provide a token or username/password",
            }
        async with httpx.AsyncClient(**self._client_kwargs()) as client:
            try:
                resp = await client.get(
                    f"{self._base_url}/services/server/info",
                    headers=self._headers(),
                    params={"output_mode": "json"},
                )
                resp.raise_for_status()
                version = resp.json().get("entry", [{}])[0].get("content", {}).get("version")
                return {"success": True, "connector": self.connector_id, "version": version}
            except Exception as exc:
                detail = str(exc).replace("\r", " ").replace("\n", " ")[:240]
                logger.warning(
                    "splunk.test_connection.failed",
                    error_type=type(exc).__name__,
                    error=detail,
                )
                return {
                    "success": False,
                    "connector": self.connector_id,
                    "error": f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__,
                }

    def _poll_earliest(self, since_seconds: int) -> str:
        """SPL earliest_time for this poll.

        * No checkpoint → configured ``earliest_time`` (default ``-90d@d``).
        * With checkpoint → resume from the stored event timestamp, but never
          open a window larger than ``_MAX_CATCHUP_SECONDS`` in one poll
          (avoids Splunk job timeouts that leave the connector unhealthy).
        * Checkpoint without a parseable time → cadence lookback as fallback.
        """
        if not self._checkpoint:
            return self._earliest_time
        cp_time = str(self._checkpoint.get("time") or "").strip()
        if not cp_time:
            lookback = max(int(since_seconds), 60) + 120
            return f"-{lookback}s"
        cp_ts = _time_sort_key(cp_time)
        floor = datetime.now(UTC) - timedelta(seconds=max(300, _MAX_CATCHUP_SECONDS))
        if cp_ts is not None and cp_ts < floor.timestamp():
            return floor.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")
        return cp_time

    async def fetch_alerts(self, since_seconds: int = 300) -> list[dict[str, Any]]:
        # First poll / no checkpoint → connector earliest_time (default 90d).
        # Later polls → from checkpoint time; connector + fusion dedupe by
        # source_guid / fingerprint so already-accepted rows are skipped.
        earliest = self._poll_earliest(since_seconds)
        async with httpx.AsyncClient(**self._client_kwargs()) as client:
            rows = await self._fetch_rows(client, earliest)

        ordered = self._order_and_checkpoint(rows)
        return [self.normalize(r) for r in ordered]

    async def _fetch_rows(self, client: httpx.AsyncClient, earliest: str) -> list[dict[str, Any]]:
        """Run the configured search and return result rows.

        Precedence:

        1. Operator-authored ``custom_search`` — never rewritten.
        2. ``query_mode=simple`` (or ``auto`` above the notable threshold) — the
           low-memory projection, with the LLM payload built in Python.
        3. Named saved search / ``index=`` shorthand / platform default — the
           full Mission Control pipeline (the historical behaviour).

        Flow provenance is recorded per poll in ``self._poll_provenance`` and
        attached to every normalized event, so the Runbook can say which mode
        produced the alert instead of the mode being invisible.
        """
        self._poll_provenance = None

        custom = self._custom_search
        if custom and not _is_replaceable_notable_search(custom) and not _is_platform_default_spl(custom):
            search = _normalize_custom_spl(custom)
            rows = await self._run_adhoc(
                client, search, earliest, oneshot=_should_oneshot(search)
            )
            await self._attach_rule_context(client, rows)
            self._poll_provenance = self._provenance(
                mode="custom", reason="operator_configured", volume=None
            )
            return rows

        mode, reason, volume = await self._select_query_mode(client, earliest)
        if mode == "simple":
            rows = await self._run_adhoc(
                client,
                f"search index={self._notable_index()} | table _time _raw",
                earliest,
                oneshot=False,
            )
            await self._attach_rule_context(client, rows)
            self._poll_provenance = self._provenance(
                mode="simple", reason=reason, volume=volume
            )
            return rows

        try:
            rows = await self._fetch_pipeline(client, earliest)
        except Exception as exc:  # noqa: BLE001 — memory/timeout failures are the whole point
            if not self._fallback_to_simple:
                raise
            detail = str(exc).replace("\r", " ").replace("\n", " ")[:200]
            logger.warning(
                "splunk.pipeline_failed_falling_back_to_simple",
                error_type=type(exc).__name__,
                error=detail,
            )
            rows = await self._run_adhoc(
                client,
                f"search index={self._notable_index()} | table _time _raw",
                earliest,
                oneshot=False,
            )
            await self._attach_rule_context(client, rows)
            self._poll_provenance = self._provenance(
                mode="simple",
                reason="pipeline_failed",
                volume=None,
                extra={
                    "fallback_from": "pipeline",
                    "fallback_error": f"{type(exc).__name__}: {detail}",
                },
            )
            return rows

        self._poll_provenance = self._provenance(mode="pipeline", reason=reason, volume=volume)
        return rows

    def _provenance(
        self,
        *,
        mode: str,
        reason: str,
        volume: int | None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Build the per-poll provenance block attached to each event."""
        from_query = mode == "pipeline"
        caveats: list[str] = []
        if not from_query:
            caveats.append("simple_query_projection")
            if not self._enable_rule_enrichment:
                caveats.append("macros_not_expanded")
        provenance: dict[str, Any] = {
            "source": self.connector_id,
            "query_mode": mode,
            "reason": reason,
            "notable_volume": volume,
            "threshold": self._pipeline_max_notables if self._query_mode == "auto" else None,
            "llm_payload_source": "query" if from_query else "code",
            "caveats": caveats,
        }
        if extra:
            provenance.update(extra)
        return provenance

    async def _fetch_pipeline(self, client: httpx.AsyncClient, earliest: str) -> list[dict[str, Any]]:
        """The historical search precedence, unchanged.

        Saved search → ``index=`` shorthand → platform Mission Control default.
        """
        ss = self._saved_search
        if ss and not ss.startswith("index="):
            sid = await self._dispatch_saved(client, ss, earliest)
            if not sid:
                return []
            await self._await_job(client, sid)
            return await self._collect_results(client, sid)
        if ss.startswith("index=") and ss[len("index=") :].strip() not in ("", "notable", _DEFAULT_INDEX):
            index = ss[len("index=") :].strip()
            return await self._run_adhoc(client, f"search index={index}", earliest, oneshot=False)
        return await self._run_adhoc(
            client,
            mission_control_spl(index=self._notable_index()),
            earliest,
            oneshot=False,
        )

    async def _select_query_mode(
        self, client: httpx.AsyncClient, earliest: str
    ) -> tuple[str, str, int | None]:
        """Return ``(mode, reason, notable_volume)`` for this poll.

        ``auto`` is the only mode that spends a search on deciding; ``simple``
        and ``pipeline`` are operator choices and answer immediately.
        """
        if self._query_mode == "simple":
            return "simple", "operator_configured", None
        if self._query_mode != "auto":
            return "pipeline", "operator_configured", None

        volume = await self._preflight_count(client, earliest)
        if volume is not None and volume > self._pipeline_max_notables:
            return "simple", "volume_above_threshold", volume
        return "pipeline", "auto_below_threshold", volume

    def _notable_index(self) -> str:
        """Index the managed query targets, honouring full-query index edits."""
        custom_index = _search_index(self._custom_search)
        if custom_index:
            return custom_index
        saved = self._saved_search
        if saved.startswith("index="):
            candidate = saved[len("index=") :].strip()
            if candidate and candidate not in ("notable", _DEFAULT_INDEX):
                return candidate
        return _DEFAULT_INDEX

    async def _preflight_count(self, client: httpx.AsyncClient, earliest: str) -> int | None:
        """Cheap ``| stats count`` over the poll window (auto mode only).

        Returns ``None`` when the count could not be determined. The caller then
        keeps the pipeline — guessing "probably big" would silently downgrade
        every instance whose count search is restricted by role or index ACL.
        """
        spl = f"search index={self._notable_index()} | stats count"
        try:
            rows = await self._run_adhoc(client, spl, earliest, oneshot=True)
        except Exception as exc:  # noqa: BLE001 — a failed probe must not fail the poll
            logger.info(
                "splunk.preflight_count_failed",
                error_type=type(exc).__name__,
                error=str(exc).replace("\r", " ").replace("\n", " ")[:200],
            )
            return None
        if not rows:
            return 0
        try:
            return int(float(rows[0].get("count")))
        except (TypeError, ValueError):
            return None

    async def _attach_rule_context(
        self, client: httpx.AsyncClient, rows: list[dict[str, Any]]
    ) -> None:
        """Join durable saved-search context onto every lightweight row."""
        del client
        if not rows or not self._enable_rule_enrichment:
            return

        names: list[str] = []
        for row in rows:
            enriched = _enrich_notable_row(row)
            name = _first_scalar(enriched.get("search_name") or enriched.get("source"))
            normalized = str(name).strip() if name not in (None, "") else ""
            if normalized and normalized not in names:
                names.append(normalized)

        contexts: dict[str, dict[str, Any]] = {}
        if self._rule_context_loader is not None and names:
            try:
                loaded = await self._rule_context_loader(names)
                contexts = {
                    str(key).strip().casefold(): value
                    for key, value in loaded.items()
                    if isinstance(value, dict)
                }
            except Exception as exc:  # noqa: BLE001 - enrichment is fail-soft
                logger.info(
                    "splunk.rule_context_load_failed",
                    error_type=type(exc).__name__,
                    detail=str(exc).replace("\r", "").replace("\n", " ")[:200],
                )

        for row in rows:
            enriched = _enrich_notable_row(row)
            name = _first_scalar(enriched.get("search_name") or enriched.get("source"))
            if not name:
                row["_rule_context"] = {"lookup_miss": "search_name_unavailable"}
                continue
            context = contexts.get(str(name).strip().casefold())
            row["_rule_context"] = (
                dict(context)
                if context
                else {"lookup_miss": str(name)}
            )

    async def fetch_rule_context_entries(self) -> list[dict[str, Any]]:
        """Fetch one complete live snapshot for durable rule-context sync."""
        async with httpx.AsyncClient(**self._client_kwargs(timeout=90.0)) as client:
            saved_resp = await client.get(
                f"{self._base_url}/servicesNS/-/-/saved/searches",
                headers=self._headers(),
                params={"output_mode": "json", "count": 0},
            )
            saved_resp.raise_for_status()
            saved_entries = saved_resp.json().get("entry") or []

            contexts: dict[str, dict[str, Any]] = {}
            macro_names: set[str] = set()
            for raw_entry in saved_entries:
                if not isinstance(raw_entry, dict):
                    continue
                content = raw_entry.get("content")
                content = content if isinstance(content, dict) else {}
                enabled = str(
                    content.get("action.correlationsearch.enabled") or ""
                ).strip().lower()
                disabled = str(content.get("disabled") or "0").strip().lower()
                has_correlation_action = any(
                    key in content
                    for key in (
                        "action.correlationsearch.annotations",
                        "action.notable.param.rule_title",
                        "action.notable.param.rule_description",
                    )
                )
                if enabled not in {"1", "true", "yes", "enabled"} and not has_correlation_action:
                    continue
                is_enabled = (
                    enabled in {"1", "true", "yes", "enabled"}
                    and disabled in {"0", "false", "no", ""}
                )

                name = str(raw_entry.get("name") or content.get("title") or "").strip()
                if not name:
                    continue
                spl = str(
                    content.get("search") or content.get("qualifiedSearch") or ""
                ).strip()
                refs = [
                    ref
                    for ref in self._macro_refs(spl)
                    if not _MACRO_FILTER_IGNORE_RE.match(ref)
                ]
                macro_names.update(refs)

                annotations = content.get("action.correlationsearch.annotations")
                if isinstance(annotations, str):
                    try:
                        annotations = json.loads(annotations)
                    except (TypeError, ValueError):
                        annotations = {}
                annotations = annotations if isinstance(annotations, dict) else {}
                rule_id = annotations.get("rule_id") or annotations.get("ruleId")
                if rule_id in (None, ""):
                    match = re.search(
                        r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                        r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
                        spl,
                    )
                    rule_id = match.group(0) if match else None
                rule_id = str(rule_id).strip() if rule_id not in (None, "") else None
                output_fields = self._catalog_output_fields(spl)
                field_kinds = self._catalog_field_kinds(output_fields)
                security_domain = annotations.get("security_domain")
                contexts[name.casefold()] = {
                    "rule_name": name,
                    "search_name": name,
                    "content_name": str(
                        content.get("action.notable.param.rule_title") or name
                    ).strip(),
                    "spl": spl or None,
                    "earliest": content.get("dispatch.earliest_time"),
                    "latest": content.get("dispatch.latest_time"),
                    "title_template": content.get("action.notable.param.rule_title"),
                    "description_template": content.get(
                        "action.notable.param.rule_description"
                    ),
                    "description": content.get("description"),
                    "is_enabled": is_enabled,
                    "cron_schedule": content.get("cron_schedule"),
                    "macro_refs": refs,
                    "rule_id": rule_id,
                    "security_domain": (
                        str(security_domain).strip() if security_domain else None
                    ),
                    "output_fields": output_fields,
                    "field_kinds": field_kinds,
                    "observation_shape": self._catalog_observation_shape(output_fields),
                    "observation_key_columns": self._catalog_key_columns(
                        output_fields, field_kinds
                    ),
                    "key_columns_by_kind": self._catalog_key_columns_by_kind(field_kinds),
                }

            macro_catalog: dict[str, dict[str, Any]] = {}
            if macro_names:
                macro_resp = await client.get(
                    f"{self._base_url}/servicesNS/-/-/configs/conf-macros",
                    headers=self._headers(),
                    params={"output_mode": "json", "count": 0},
                )
                macro_resp.raise_for_status()
                for raw_macro in macro_resp.json().get("entry") or []:
                    if not isinstance(raw_macro, dict):
                        continue
                    name = str(raw_macro.get("name") or "").strip()
                    content = raw_macro.get("content")
                    content = content if isinstance(content, dict) else {}
                    if name:
                        macro_catalog[name.casefold()] = {
                            "name": name,
                            "definition": content.get("definition") or "(not found)",
                            "description": content.get("description"),
                        }

            entries: list[dict[str, Any]] = []
            for context in contexts.values():
                macros: list[dict[str, Any]] = []
                for ref in context.pop("macro_refs"):
                    macro = macro_catalog.get(ref.casefold())
                    definition = str((macro or {}).get("definition") or "(not found)")
                    if ref.endswith("_filter"):
                        category = "filter"
                    elif re.match(
                        r"^(sysmon|win_eventlog|linux_.*|macos_.*|.*_index)$",
                        ref,
                    ):
                        category = "data_source"
                    elif ref.startswith("process_"):
                        category = "process_match"
                    elif re.fullmatch(r"[0-9.]+", definition):
                        category = "config"
                    else:
                        category = "other"
                    macros.append({
                        "name": ref,
                        "category": category,
                        "is_active_filter": (
                            "yes"
                            if category == "filter"
                            and definition not in {"search *", "(not found)", ""}
                            else "no"
                        ),
                        "definition": definition,
                        "description": (macro or {}).get("description"),
                    })
                context["macros"] = macros
                entries.append(context)
            return entries

    @staticmethod
    def _macro_refs(spl: str) -> list[str]:
        """Return all distinct backtick macro references in a rule SPL."""
        seen: list[str] = []
        for match in _MACRO_REF_RE.findall(spl or ""):
            if match and match not in seen:
                seen.append(match)
        return seen

    async def _dispatch_saved(
        self, client: httpx.AsyncClient, name: str, earliest: str
    ) -> str | None:
        resp = await client.post(
            f"{self._base_url}/services/saved/searches/{quote(name, safe='')}/dispatch",
            headers=self._headers(),
            data={
                "output_mode": "json",
                "dispatch.earliest_time": earliest,
                "dispatch.latest_time": "now",
                "trigger_actions": "0",
            },
        )
        resp.raise_for_status()
        return self._extract_sid(resp)

    async def _run_adhoc(
        self,
        client: httpx.AsyncClient,
        search: str,
        earliest: str,
        *,
        oneshot: bool,
    ) -> list[dict[str, Any]]:
        """POST /services/search/jobs. Oneshot returns JSON rows in one round-trip."""
        data: dict[str, str] = {
            "search": search,
            "earliest_time": earliest,
            "latest_time": "now",
            "output_mode": "json",
        }
        if oneshot:
            data["exec_mode"] = "oneshot"
        resp = await client.post(
            f"{self._base_url}/services/search/jobs",
            headers=self._headers(),
            data=data,
        )
        try:
            resp.raise_for_status()
        except Exception as e:
            logger.error(
                "splunk.query_failed",
                status=resp.status_code,
                query=search,
                error=str(e),
                response_text=resp.text[:500],
            )
            raise
        if oneshot:
            try:
                body = resp.json()
            except ValueError:
                body = None
            if isinstance(body, dict) and "results" in body:
                rows = body.get("results") or []
                return [r for r in rows if isinstance(r, dict)]
        sid = self._extract_sid(resp)
        if not sid:
            return []
        await self._await_job(client, sid)
        return await self._collect_results(client, sid)

    @staticmethod
    def _extract_sid(resp: httpx.Response) -> str | None:
        try:
            data = resp.json()
            if isinstance(data, dict) and data.get("sid"):
                return str(data["sid"])
        except (ValueError, KeyError):
            pass
        match = re.search(r"<sid>([^<]+)</sid>", resp.text)
        return match.group(1) if match else None

    async def _await_job(self, client: httpx.AsyncClient, sid: str) -> str:
        for _ in range(_JOB_POLL_ATTEMPTS):
            resp = await client.get(
                f"{self._base_url}/services/search/jobs/{sid}",
                headers=self._headers(),
                params={"output_mode": "json"},
            )
            resp.raise_for_status()
            state = str(
                resp.json().get("entry", [{}])[0].get("content", {}).get("dispatchState", "")
            ).upper()
            if state == "DONE":
                return state
            if state in {"FAILED", "PAUSED"}:
                raise RuntimeError(f"splunk search job {sid} ended in state {state}")
            await asyncio.sleep(_JOB_POLL_INTERVAL_S)
        # Surface timeout to the scheduler so the poll is recorded as a failure
        # instead of shipping a silent empty/partial result and looking "synced".
        raise TimeoutError(f"splunk search job {sid} did not finish within poll budget")

    async def _collect_results(self, client: httpx.AsyncClient, sid: str) -> list[dict[str, Any]]:
        """Page through every result (#529) — no more silent ``head 100`` cap."""
        rows: list[dict[str, Any]] = []
        offset = 0
        for _ in range(_MAX_PAGES):
            resp = await client.get(
                f"{self._base_url}/services/search/jobs/{sid}/results",
                headers=self._headers(),
                params={"output_mode": "json", "count": self._page_size, "offset": offset},
            )
            resp.raise_for_status()
            page = resp.json().get("results", [])
            if not page:
                break
            rows.extend(page)
            if len(page) < self._page_size:
                break
            offset += len(page)
        return rows

    @staticmethod
    def _event_time(row: dict[str, Any]) -> str:
        return str(row.get("_time") or row.get("event_time") or "")

    @staticmethod
    def _event_tiebreak(row: dict[str, Any]) -> str:
        return _stable_external_id(row)

    def _order_and_checkpoint(self, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Return only events newer than the watermark / not already seen.

        Splunk ``earliest_time`` is inclusive, so every poll re-reads the
        watermark second. Without an id set, those overlaps were pushed again
        and ``events_ingested`` grew even when nothing new arrived. Timeless
        catalog rows (no ``_time``) use the same ``seen`` ring so Sync does
        not re-count the full snapshot.
        """
        enriched = [_enrich_notable_row(r) if isinstance(r, dict) else r for r in rows]
        ordered = sorted(
            enriched,
            key=lambda r: (
                _time_sort_key(self._event_time(r)) is None,
                _time_sort_key(self._event_time(r)) or 0.0,
                self._event_tiebreak(r),
            ),
        )
        cp = self._checkpoint or {}
        seen: set[str] = {str(item) for item in (cp.get("seen") or []) if item}
        cp_time_key = _time_sort_key(str(cp.get("time") or ""))
        cp_id = str(cp.get("id") or "")
        has_timed_rows = any(self._event_time(r) for r in ordered)
        fresh: list[dict[str, Any]] = []
        for row in ordered:
            eid = self._event_tiebreak(row)
            if eid and eid in seen:
                continue
            row_time_raw = self._event_time(row)
            row_time_key = _time_sort_key(row_time_raw)
            if has_timed_rows and str(cp.get("time") or "") and row_time_raw:
                if cp_time_key is not None and row_time_key is not None:
                    if (row_time_key, eid) <= (cp_time_key, cp_id):
                        continue
                elif (row_time_raw, eid) <= (str(cp.get("time") or ""), cp_id):
                    # Unparseable timestamps (legacy fixtures) — string compare.
                    continue
            fresh.append(row)
        if not fresh:
            self._next_checkpoint = None
            return []
        merged_seen: list[str] = []
        for item in list(cp.get("seen") or []) + [self._event_tiebreak(r) for r in fresh]:
            text = str(item or "")
            if not text or text in merged_seen:
                continue
            merged_seen.append(text)
        merged_seen = merged_seen[-_CHECKPOINT_SEEN_CAP:]
        last = fresh[-1]
        last_time = self._event_time(last) if has_timed_rows else str(cp.get("time") or "")
        last_id = self._event_tiebreak(last)
        self._next_checkpoint = {
            "time": last_time,
            "id": last_id,
            "seen": [last_id] if has_timed_rows else merged_seen,
            "scope": self._checkpoint_scope,
        }
        return fresh

    async def lookup_notable(
        self,
        title: str,
        host: str | None = None,
        notable_id: str | None = None,
    ) -> dict[str, Any] | None:
        """Return the latest notable row for this ES rule (+ optional entity/id).

        Clears per-poll provenance: a lookup is not a poll, and attaching the
        previous poll's mode would misreport where this row came from.

        Optimized for re-enrich / hydrate: at most **two** oneshot searches
        over a 30-day window (not a full job + 90-day poll).
        """
        self._poll_provenance = None
        # Lookups are small (head 5) — oneshot is fine and much faster than
        # create-job + poll, which was hanging the bulk re-enrich loop.
        lookup_earliest = "-30d"
        async with httpx.AsyncClient(**self._client_kwargs(timeout=60.0)) as client:
            nid = (notable_id or "").strip()
            if nid:
                nid_q = _spl_quote(nid)
                rows = await self._run_adhoc(
                    client,
                    mission_control_spl(
                        f'(notable_id="{nid_q}" OR source_event_id="{nid_q}" OR source_guid="{nid_q}")',
                        limit=3,
                    ),
                    lookup_earliest,
                    oneshot=True,
                )
                if rows:
                    return self.normalize(rows[0])

            title_q = _spl_quote((title or "").strip())
            if not title_q:
                return None
            # Single title search; prefer entity match in Python (avoids a 2nd Splunk trip).
            rows = await self._run_adhoc(
                client,
                mission_control_spl(f'(search_name="{title_q}" OR source="{title_q}")', limit=10),
                lookup_earliest,
                oneshot=True,
            )
            if not rows:
                return None
            entity = (host or "").strip().lower()
            if entity:
                for row in rows:
                    enriched = _enrich_notable_row(row) if isinstance(row, dict) else row
                    hay = " ".join(
                        str(enriched.get(k) or "").lower()
                        for k in ("dvc", "dest", "host", "src", "src_ip")
                    )
                    if entity in hay:
                        return self.normalize(enriched)
            return self.normalize(rows[0])

    async def query(self, unified: UnifiedQuery) -> list[dict[str, Any]]:
        """Run a translated SPL search and return raw rows."""
        index = self._saved_search if self._saved_search.startswith("index=") else _DEFAULT_INDEX
        spl = to_spl(unified, index=index)
        async with httpx.AsyncClient(**self._client_kwargs()) as client:
            resp = await client.post(
                f"{self._base_url}/services/search/jobs",
                headers=self._headers(),
                data={"search": spl, "output_mode": "json", "exec_mode": "oneshot"},
            )
            resp.raise_for_status()
            return list(resp.json().get("results", []))

    def _annotations_from_row(self, row: dict[str, Any]) -> dict[str, Any]:
        """Normalise notable annotations into the payload's fixed key set."""

        def _normalise_value(key: str, value: Any) -> Any:
            if isinstance(value, (list, tuple, set)):
                items: list[str] = []
                for item in value:
                    if item is None:
                        continue
                    text = str(item).strip()
                    if text and text not in items:
                        items.append(text)
                return items or None

            if isinstance(value, str):
                text = value.strip()
                if not text:
                    return None
                if text.startswith("["):
                    try:
                        parsed = json.loads(text)
                    except (TypeError, ValueError):
                        parsed = None
                    if isinstance(parsed, list):
                        return _normalise_value(key, parsed)
                if key in _ANNOTATION_ARRAY_FIELDS:
                    items = [item.strip() for item in text.split(";") if item.strip()]
                    return items or None
                return text

            return value

        out: dict[str, Any] = dict.fromkeys(_ANNOTATION_FIELDS)
        for key, column in _ANNOTATION_FIELDS.items():
            for candidate in (column, f"annotations.{key}"):
                value = row.get(candidate)
                if value not in (None, ""):
                    out[key] = _normalise_value(key, value)
                    break

        blob = row.get("annotations")
        parsed: Any = blob
        if isinstance(blob, str) and blob.strip().startswith("{"):
            try:
                parsed = json.loads(blob)
            except (TypeError, ValueError):
                parsed = None
        if isinstance(parsed, dict):
            for key, value in parsed.items():
                if key in out and out[key] in (None, "") and value not in (None, ""):
                    out[key] = _normalise_value(key, value)
        return out

    @staticmethod
    def _time_window(row: dict[str, Any]) -> dict[str, Any]:
        """Absolute Splunk window plus display-only configured expressions."""
        timezone = _timezone_from_row(row)
        earliest = _epoch(row.get("info_min_time"))
        latest = _epoch(row.get("info_max_time"))
        search = _epoch(row.get("info_search_time"))

        configured_earliest = _scalar_text(row.get("rule_earliest"))
        configured_latest = _scalar_text(row.get("rule_latest"))

        if earliest is not None and earliest > 0 and latest is not None and latest > 0:
            duration = max(0, int(latest - earliest))
            if duration <= 300:
                specificity = "instant"
            elif duration <= 3600:
                specificity = "narrow"
            elif duration <= 7200:
                specificity = "standard"
            elif duration <= 86400:
                specificity = "broad"
            else:
                specificity = "excessive"
            quality = "valid" if latest > earliest else "invalid"
            return {
                "earliest": _iso(earliest, timezone),
                "latest": _iso(latest, timezone),
                "search_time": _iso(search, timezone),
                "configured_earliest": configured_earliest,
                "configured_latest": configured_latest,
                "source": "notable_info",
                "duration_seconds": duration,
                "quality": quality,
                "specificity": specificity,
                "score_contribution": 0,
            }

        return {
            "earliest": None,
            "latest": None,
            "search_time": _iso(search, timezone),
            "configured_earliest": configured_earliest,
            "configured_latest": configured_latest,
            "source": "unknown",
            "duration_seconds": 0,
            "quality": "missing",
            "specificity": "instant",
            "score_contribution": 0,
        }

    @staticmethod
    def _alert_time(row: dict[str, Any]) -> str | None:
        """Return the notable alert timestamp while preserving its source offset."""
        value = _first_scalar(row.get("_time"))
        parsed = _parse_datetime(value)
        if parsed is None:
            return None
        timezone = _timezone_from_row(row)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone)
        return _format_datetime(parsed, timezone)

    @staticmethod
    def _event_datetime(row: dict[str, Any]) -> tuple[float | None, str]:
        """Event time + where it came from (first event vs alert-time fallback).

        Prefer ``firstTime`` from the contributing event. When that is missing
        but the notable still carries network/entity fields (``src`` /
        ``src_ip`` / ``dest`` / …), treat ``_time`` / ``info_min_time`` as a
        real first-event stamp — WAF and web-attack notables routinely omit
        ``firstTime`` while embedding attacker IPs in rule-specific fields.
        """
        timezone = _timezone_from_row(row)
        first_time = _first_scalar(row.get("firstTime"))
        parsed = _parse_datetime(first_time)
        if parsed is not None:
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone)
            else:
                timezone = parsed.tzinfo
            return parsed.timestamp(), "first_event"

        event_epoch = _epoch(row.get("event_epoch"))
        if event_epoch is not None:
            return event_epoch, "first_event"

        info_min = _epoch(row.get("info_min_time"))
        entity_keys = (
            "src",
            "src_ip",
            "srcip",
            "dest",
            "dest_ip",
            "dst",
            "dst_ip",
            "client_ip",
            "saddr",
            "daddr",
            "source_ip",
            "destination_ip",
        )
        has_entity = any(
            _first_scalar(row.get(key)) not in (None, "") for key in entity_keys
        )
        if has_entity:
            for candidate in (info_min, _epoch(row.get("_time"))):
                if candidate is not None:
                    return candidate, "first_event"

        parsed = _parse_datetime(row.get("_time"))
        if parsed is None:
            return None, "alert_time_fallback"
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone)
        return parsed.timestamp(), "alert_time_fallback"

    @staticmethod
    def _catalog_output_fields(spl: str) -> list[str]:
        """Best-effort output-field extraction for custom rules not in the seed."""
        fields: set[str] = set()
        for table_match in re.findall(r"(?:^|\|)\s*table\s+([^|]+)", spl, flags=re.IGNORECASE):
            for field in table_match.split():
                cleaned = re.sub(r"^[^A-Za-z0-9_.{}\-]+|[^A-Za-z0-9_.{}\-]+$", "", field)
                if cleaned and cleaned not in {"_time", "_raw"}:
                    fields.add(cleaned)
        for alias_match in re.findall(
            r"(?:values|count|dc|avg|sum|min|max|first|last)\s*\([^)]*\)\s+as\s+([A-Za-z0-9_.{}\-]+)",
            spl,
            flags=re.IGNORECASE,
        ):
            fields.add(alias_match)
        by_match = re.findall(r"(?:^|\|)\s*(?:stats|chart)\b[^|]*\bby\s+([^|]+)", spl, flags=re.IGNORECASE)
        for by_fields in by_match:
            for field in re.split(r"[\s,]+", by_fields):
                cleaned = re.sub(r"^[^A-Za-z0-9_.{}\-]+|[^A-Za-z0-9_.{}\-]+$", "", field)
                if cleaned:
                    fields.add(cleaned)
        return sorted(fields)

    async def fetch_rule_catalog_entries(self) -> list[dict[str, Any]]:
        """Fetch every enabled Enterprise Security correlation search."""
        entries: dict[str, dict[str, Any]] = {}
        try:
            async with httpx.AsyncClient(**self._client_kwargs(timeout=90.0)) as client:
                resp = await client.get(
                    f"{self._base_url}/servicesNS/-/-/saved/searches",
                    headers=self._headers(),
                    params={"output_mode": "json", "count": 0},
                )
                resp.raise_for_status()
                data = resp.json()
        except Exception as exc:  # noqa: BLE001 — catalog sync is best-effort
            logger.warning(
                "splunk.full_rule_catalog_failed",
                error_type=type(exc).__name__,
            )
            return []

        for raw_entry in data.get("entry") or []:
            if not isinstance(raw_entry, dict):
                continue
            content = raw_entry.get("content")
            content = content if isinstance(content, dict) else {}
            enabled = str(content.get("action.correlationsearch.enabled") or "").strip().lower()
            if enabled not in {"1", "true", "yes", "enabled"}:
                continue

            name = str(raw_entry.get("name") or content.get("title") or "").strip()
            if not name:
                continue
            spl = str(content.get("search") or "").strip()

            annotations = content.get("action.correlationsearch.annotations")
            if isinstance(annotations, str):
                try:
                    annotations = json.loads(annotations)
                except (TypeError, ValueError):
                    annotations = {}
            annotations = annotations if isinstance(annotations, dict) else {}

            rule_id = annotations.get("rule_id") or annotations.get("ruleId")
            rule_id = str(rule_id).strip() if rule_id not in (None, "") else None
            if rule_id is None:
                match = re.search(
                    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
                    spl,
                )
                rule_id = match.group(0) if match else None

            security_domain = annotations.get("security_domain")
            security_domain = str(security_domain).strip() if security_domain else None
            output_fields = self._catalog_output_fields(spl)

            entry = entries.setdefault(name.lower(), {
                "rule_name": name,
                "content_name": str(content.get("action.notable.param.rule_title") or name).strip(),
                "rule_id": rule_id,
                "security_domain": security_domain,
                "output_fields": set(),
                "field_kinds": {},
                "observation_shape": "generic",
                "observation_key_columns": [],
                "key_columns_by_kind": {},
            })
            if entry["rule_id"] is None and rule_id:
                entry["rule_id"] = rule_id
            if entry["security_domain"] is None and security_domain:
                entry["security_domain"] = security_domain
            entry["output_fields"].update(output_fields)

        out: list[dict[str, Any]] = []
        for entry in entries.values():
            fields = sorted(entry["output_fields"])
            field_kinds = self._catalog_field_kinds(fields)
            key_columns = self._catalog_key_columns(fields, field_kinds)
            entry["output_fields"] = fields
            entry["field_kinds"] = field_kinds
            entry["observation_shape"] = self._catalog_observation_shape(fields)
            entry["observation_key_columns"] = key_columns
            entry["key_columns_by_kind"] = self._catalog_key_columns_by_kind(field_kinds)
            out.append(entry)
        return out

    @staticmethod
    def _catalog_field_kinds(fields: list[str]) -> dict[str, str]:
        host_fields = {"dest", "dvc", "host", "hostname", "computer", "computername", "workstation", "endpoint", "server", "node", "asset", "cluster_name", "pod", "pod_name", "container_name"}
        user_fields = {"user", "user_id", "username", "user_name", "account", "account_name", "src_user", "subject_user"}
        process_fields = {"Image", "image", "process", "process_name", "process_exec", "process_path", "parent_process", "parent_process_name", "parent_process_exec", "parent_process_path", "original_file_name"}
        guid_fields = {"process_guid", "parent_process_guid", "process_id", "parent_process_id", "source_guid"}
        ip_fields = {"src", "src_ip", "dest_ip", "ip", "source_ip", "destination_ip", "answer"}
        domain_fields = {"domain", "query", "hostname_domain", "url_domain"}
        hash_fields = {"file_hash", "process_hash", "sha256", "md5", "hash"}
        file_fields = {"file", "file_name", "file_path", "TargetFilename", "object"}
        url_fields = {"url", "uri", "http_url"}
        signature_fields = {"signature", "signature_id", "rule", "detection_name"}

        kinds: dict[str, str] = {}
        for field in fields:
            lower = field.lower()
            kind = None
            if field in host_fields or lower in {name.lower() for name in host_fields}:
                kind = "host"
            elif field in user_fields or lower in {name.lower() for name in user_fields}:
                kind = "user"
            elif field in process_fields or lower in {name.lower() for name in process_fields}:
                kind = "process_name"
            elif field in guid_fields or lower in {name.lower() for name in guid_fields}:
                kind = "process_guid"
            elif field in ip_fields or lower in {name.lower() for name in ip_fields}:
                kind = "ip"
            elif field in domain_fields:
                kind = "domain"
            elif field in hash_fields:
                kind = "hash"
            elif field in file_fields:
                kind = "file"
            elif field in url_fields:
                kind = "url"
            elif field in signature_fields:
                kind = "signature"
            if kind:
                kinds[field] = kind
        return kinds

    @staticmethod
    def _catalog_observation_shape(fields: list[str]) -> str:
        names = set(fields)
        if names & {"process_name", "process_exec", "process_path", "Image", "parent_process", "process_guid"}:
            return "process_exec"
        if names & {"src", "src_ip", "dest", "dest_ip", "transport", "dest_port", "protocol"}:
            return "network_flow"
        if names & {"file_name", "file_path", "file_hash", "TargetFilename"}:
            return "file_identity"
        if names & {"user", "user_id", "src_user", "account", "username"}:
            return "account_activity"
        if names & {"dest", "dvc", "host", "hostname"}:
            return "host_activity"
        return "generic"

    @staticmethod
    def _catalog_key_columns(fields: list[str], field_kinds: dict[str, str]) -> list[str]:
        kind_priority = {"host": 0, "process_guid": 1, "process_name": 2, "user": 3, "ip": 4, "domain": 5}
        keys = [field for field in fields if field in field_kinds]
        return sorted(keys, key=lambda field: (kind_priority.get(field_kinds[field], 99), fields.index(field)))[:8]

    @staticmethod
    def _catalog_key_columns_by_kind(field_kinds: dict[str, str]) -> dict[str, list[str]]:
        by_kind: dict[str, list[str]] = {}
        for field, kind in field_kinds.items():
            by_kind.setdefault(kind, []).append(field)
        return by_kind

    def collect_rule_catalog_entries(self, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Build tenant-ready runtime catalog entries from actual Splunk rows."""
        entries: dict[str, dict[str, Any]] = {}
        for event in events:
            if not isinstance(event, dict):
                continue
            raw = event.get("raw_event")
            row = raw if isinstance(raw, dict) else event
            payload = event.get("llm_payload")
            if payload is None:
                payload = row.get("llm_payload")
            if isinstance(payload, str):
                try:
                    payload = json.loads(payload)
                except (TypeError, ValueError):
                    payload = None
            payload = payload if isinstance(payload, dict) else {}

            rule_name = _first_scalar(
                row.get("search_name")
                or payload.get("rule_name")
                or event.get("title")
            )
            if rule_name is None:
                continue
            name = str(rule_name).strip()
            if not name:
                continue

            rule_id_value = _first_scalar(
                row.get("detection_id")
                or row.get("rule_id")
                or payload.get("rule_id")
            )
            rule_id = str(rule_id_value).strip() if rule_id_value not in (None, "") else None

            alert_fields = payload.get("alert_fields")
            if not isinstance(alert_fields, dict):
                alert_fields = {}
            output_fields = sorted(
                str(field)
                for field in alert_fields
                if str(field)
                and not _ALERT_FIELD_EXCLUDE_RE.match(str(field))
            )

            security_domain = payload.get("security_domain")
            if security_domain in (None, ""):
                security_domain = _first_scalar(row.get("security_domain") or row.get("orig_security_domain"))

            entry_key = name.lower()
            entry = entries.setdefault(entry_key, {
                "rule_name": name,
                "content_name": name,
                "rule_id": rule_id,
                "security_domain": str(security_domain).strip() if security_domain else None,
                "output_fields": set(),
            })
            if entry["rule_id"] is None and rule_id:
                entry["rule_id"] = rule_id
            entry["output_fields"].update(output_fields)

        out: list[dict[str, Any]] = []
        for entry in entries.values():
            entry["output_fields"] = sorted(entry["output_fields"])
            out.append(entry)
        return out

    def _build_llm_payload(self, row: dict[str, Any]) -> dict[str, Any]:
        """Assemble the LLM evidence payload from the returned columns.

        Mirrors the shape ``_MISSION_CONTROL_PIPELINE`` emits so agents and the
        alert workbench read one schema regardless of which mode produced the
        row. Anything the simple projection cannot provide stays ``None`` and is
        named in ``_meta.caveats`` — the builder never invents a value.
        """
        row = _enrich_notable_row(row)
        context = row.get("_rule_context") if isinstance(row.get("_rule_context"), dict) else {}
        caveats: list[str] = ["simple_query_projection"]
        if context.get("skipped"):
            caveats.append("rule_enrichment_skipped")
        if not context.get("spl"):
            caveats.append("rule_spl_unavailable")

        title_name_value = _first_scalar(row.get("search_name") or row.get("source"))
        rule_name = str(title_name_value) if title_name_value is not None else ""

        title_template = (
            context.get("title_template")
            or _first_scalar(row.get("title_template_raw"))
            or _first_scalar(row.get("orig_rule_title") or row.get("rule_title") or context.get("title"))
        )
        resolved_title = _expand_splunk_tokens(
            str(title_template) if title_template is not None else None,
            row,
        )
        title = resolved_title

        description_template = (
            context.get("description_template")
            or _first_scalar(row.get("description_template_raw"))
            or _first_scalar(row.get("orig_rule_description") or row.get("rule_description"))
            or context.get("description")
        )
        description = _expand_splunk_tokens(
            str(description_template) if description_template is not None else None,
            row,
        )

        annotations = self._annotations_from_row(row)
        if any(annotations.values()):
            caveats.append("annotations_from_flattened_fields")

        alert_fields = {
            str(key): _canonical_scalar(str(key), value)
            for key, value in row.items()
            if value not in (None, "")
            and _first_scalar(value) not in (None, "")
            and not _ALERT_FIELD_EXCLUDE_RE.match(str(key))
        }

        timezone = _timezone_from_row(row)
        event_epoch, event_source = self._event_datetime(row)
        diagnostic_window = self._time_window(row)
        window = {
            "earliest": diagnostic_window.get("earliest"),
            "latest": diagnostic_window.get("latest"),
            "search_time": diagnostic_window.get("search_time"),
            "source": diagnostic_window.get("source"),
        }
        if window.get("earliest") is None and window.get("latest") is None:
            caveats.append("time_window_unavailable")

        _, event_host = _event_host(row)
        if event_host is None:
            caveats.append("event_host_unavailable")

        detected_at = self._alert_time(row)

        # Promote network entities out of alert_fields so Tier-2 pivot,
        # correlation extract, and the investigation rail see top-level IPs
        # without re-walking nested Splunk rule-specific JSON.
        src_ip = _scalar_text(
            alert_fields.get("src_ip")
            or alert_fields.get("src")
            or alert_fields.get("srcip")
            or alert_fields.get("client_ip")
            or alert_fields.get("saddr")
            or alert_fields.get("source_ip")
            or row.get("src_ip")
            or row.get("src")
        )
        dest_ip = _scalar_text(
            alert_fields.get("dest_ip")
            or alert_fields.get("dest")
            or alert_fields.get("dst_ip")
            or alert_fields.get("dst")
            or alert_fields.get("daddr")
            or alert_fields.get("destination_ip")
            or row.get("dest_ip")
            or row.get("dest")
        )
        entity = _scalar_text(row.get("entity")) or event_host or dest_ip or src_ip
        return {
            "alert_id": _first_scalar(row.get("notable_id"))
            or _stable_external_id(row),
            "alert_time": detected_at,
            "detected_at": detected_at,
            "detected_at_source": "scheduled_search",
            "event_time": _iso(event_epoch, timezone),
            "event_time_source": event_source,
            "date_context": (
                {
                    **_date_context(event_epoch, timezone),
                    "is_business_hours": (
                        "unknown"
                        if event_source != "first_event" or event_epoch is None
                        else (
                            "yes"
                            if 8 <= datetime.fromtimestamp(event_epoch, tz=timezone).hour < 18
                            and datetime.fromtimestamp(event_epoch, tz=timezone).strftime("%A")
                            in {"Saturday", "Sunday", "Monday", "Tuesday", "Wednesday"}
                            else "no"
                        )
                    ),
                }
                if event_epoch is not None
                else {}
            ),
            "rule_name": rule_name,
            "severity": _map_severity(row.get("severity") or row.get("urgency")),
            "finding_count": _canonical_scalar("finding_count", row.get("count")),
            "risk_score": _canonical_scalar("risk_score", row.get("risk_score")),
            "risk_object": _first_scalar(row.get("risk_object")),
            "risk_object_type": _first_scalar(row.get("risk_object_type")),
            # host is index/search-head metadata on ES notable rows. Prefer the
            # actual event host without falling back to it for that field.
            "entity": _scalar_text(row.get("entity")) or entity,
            "entity_type": _first_scalar(row.get("entity_type"))
            or ("ip" if entity and entity in {src_ip, dest_ip} else None),
            "src_ip": src_ip,
            "dest_ip": dest_ip,
            "detection_type": _first_scalar(row.get("detection_type")),
            "security_domain": _first_scalar(row.get("orig_security_domain") or row.get("security_domain")),
            "investigation_type": _first_scalar(row.get("investigation_type")),
            "time_window": window,
            "annotations": annotations,
            "rule": {
                "title": title,
                "title_template": str(title_template) if title_template else None,
                "description": str(description) if description else None,
                "description_template": str(description_template) if description_template else None,
                "risk_message": row.get("risk_message"),
                "next_steps": row.get("next_steps"),
                "spl": context.get("spl"),
                "spl_caveat": (
                    "Saved-search definition fetched from the REST catalog; "
                    "*_filter macros are not applied to the returned results."
                    if context.get("spl")
                    else "Not available: the simple query does not fetch the saved-search definition."
                ),
                "macro_definitions": context.get("macros") or [],
                "macro_definitions_caveat": (
                    "Current definitions from conf-macros. category=filter with is_active_filter=yes "
                    "means an allowlist is active. category=data_source shows detection scope. "
                    "category=process_match shows exact process matching. category=config shows threshold values."
                ),
            },
            "investigation_hint": _first_scalar(row.get("contributing_events_search")),
            "alert_fields": alert_fields,
            "_meta": {
                "mode": "simple",
                "caveats": caveats,
            },
        }

    def _attach_flow_metadata(self, row: dict[str, Any]) -> None:
        """Attach the LLM payload and per-poll provenance to the row.

        Both keys travel inside ``raw_event`` → OCSF ``raw_data`` → fusion's
        ``_llm_payload`` lift, which is why neither needs a connector-side
        schema change. Provenance is attached in every mode: it is a factual
        record of how the data was acquired, and the Runbook renders it.
        """
        provenance = self._poll_provenance
        mode = str((provenance or {}).get("query_mode") or "")

        # A payload the query already produced is left exactly as it arrived —
        # including its JSON-string form. ``raw_event`` is the historical record
        # of what Splunk returned, and fusion's ``_llm_payload`` lift parses the
        # string itself; re-encoding it here would rewrite that record.
        existing = row.get("llm_payload")
        has_payload = isinstance(existing, dict) or (
            isinstance(existing, str) and existing.strip().startswith("{")
        )
        if has_payload:
            existing_payload: dict[str, Any] | None = None
            if isinstance(existing, dict):
                existing_payload = existing
            elif isinstance(existing, str):
                # Preserve the historical wire form verbatim. Rule context is
                # already represented by the full-pipeline payload or must be
                # applied to an explicit dict payload.
                existing_payload = None

            context = row.get("_rule_context")
            context = context if isinstance(context, dict) else {}
            if existing_payload is not None:
                existing_rule = existing_payload.get("rule")
                existing_rule = existing_rule if isinstance(existing_rule, dict) else {}

                title_template = context.get("title_template") or existing_rule.get("title_template")
                description_template = context.get("description_template") or existing_rule.get("description_template")
                spl = context.get("spl") or existing_rule.get("spl")
                macros = context.get("macros") or existing_rule.get("macro_definitions") or []

                existing_rule["title_template"] = title_template
                existing_rule["description_template"] = description_template
                existing_rule["spl"] = spl
                existing_rule["spl_caveat"] = (
                    "Saved-search definition fetched from the REST catalog; *_filter macros are not applied to the returned results."
                    if spl
                    else "Not available: the simple query does not fetch the saved-search definition."
                )
                existing_rule["macro_definitions"] = macros
                existing_rule["macro_definitions_caveat"] = (
                    "Current definitions from conf-macros. category=filter with is_active_filter=yes means "
                    "an allowlist is active. category=data_source shows detection scope. "
                    "category=process_match shows exact process matching. category=config shows threshold values."
                )
                existing_payload["rule"] = existing_rule

                existing_payload["rule_name"] = existing_payload.get("rule_name") or _first_scalar(row.get("search_name") or row.get("source"))
                row["llm_payload"] = existing_payload
        if not has_payload and mode in {"simple", "custom"}:
            # Custom SPL and simple projection both need a canonical payload.
            # Their raw `_raw` stash still carries the rule-specific fields;
            # `_build_llm_payload` normalizes those fields and excludes fixed
            # Splunk metadata through `_ALERT_FIELD_EXCLUDE_RE`.
            row["llm_payload"] = self._build_llm_payload(row)

        if provenance:
            row["runbook_provenance"] = dict(provenance)

    def normalize(self, raw: dict[str, Any]) -> dict[str, Any]:
        if isinstance(raw, dict) and "raw_event" in raw and raw.get("source") == self.connector_id:
            return raw

        # ES correlation-search catalog rows (operator custom SPL).
        notable_name = raw.get("Notable Name") or raw.get("notable_name")
        if notable_name:
            title = str(notable_name)
            external_id = hashlib.sha256(title.encode("utf-8")).hexdigest()[:24]
            return {
                "source": self.connector_id,
                "external_id": external_id,
                "event_id": external_id,
                "title": title,
                "description": str(raw.get("Description") or raw.get("description") or ""),
                "severity": _map_severity(raw.get("Severity") or raw.get("severity")),
                "src_ip": None,
                "hostname": None,
                "raw_event": raw,
                "created_at": raw.get("_time"),
            }

        row = _enrich_notable_row(raw)
        external_id = _stable_external_id(row)
        mode = str((self._poll_provenance or {}).get("query_mode") or "")
        if mode in {"simple", "custom"}:
            row["notable_id"] = external_id
        self._attach_flow_metadata(row)
        # Splunk multivalue fields (e.g. duplicated search_name) must be
        # unwrapped — otherwise title becomes a JSON/list string in Postgres
        # and the Cases/Alerts UI shows ``['Rule', 'Rule']``.
        title = _first_scalar(
            row.get("search_name")
            or row.get("orig_rule_title")
            or row.get("source")
            or "Splunk Notable Event"
        )
        description = str(
            _first_scalar(
                row.get("orig_rule_description")
                or row.get("description")
                or row.get("_raw")
                or ""
            )
        )
        # Victim host first (dvc/dest/dest_nt_host/Computer/hostname). ``host``
        # stays only as a compatibility fallback, never as the primary identity.
        _, event_host = _event_host(row)
        hostname = event_host or _scalar_text(row.get("asset")) or _scalar_text(row.get("host"))
        # ``src`` may contain a hostname in DNS/3CX analytics; only canonical IPs belong in src_ip.
        src_ip = _as_ip(row.get("src")) or _as_ip(row.get("src_ip"))
        created_at = row.get("_time")
        # Do not mutate ``row`` here: it is the raw probe returned to the caller.
        mitre = _mitre_techniques_from_row(row)
        if mitre and not row.get("annotations_mitre_attack"):
            row["annotations_mitre_attack"] = mitre
        return {
            "source": self.connector_id,
            "external_id": external_id,
            "event_id": external_id,
            "title": str(title) if title is not None else "Splunk Notable Event",
            "description": description[:4000],
            # Severity precedence follows the query: ``severity`` first, ``urgency``
            # only as the ES fallback (the query exposes both).
            "severity": _map_severity(row.get("severity") or row.get("urgency")),
            "src_ip": src_ip,
            "hostname": hostname,
            "mitre_techniques": mitre,
            "raw_event": row,
            "created_at": str(created_at) if created_at is not None else None,
        }
