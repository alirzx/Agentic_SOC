"""Graph-based deduplication: many raw alerts collapse into few observations.

Doc §4.2 is explicit that dedup must not rely on ``alerts.dedup_hash`` (content
identity) because the same attacker action surfaces as several *different*
notables. Instead we group alerts by the topology of the action they describe,
using the rule's **own** key columns — never a fixed signature per rule
family::

    process_injection | <host> | <SourceProcessGUID> | <TargetProcessGUID>
    smb_write         | <host> | <src_user> | <RelativeTargetName> | <ShareName>
    process_exec      | <host> | <process_guid> | <process_name>
    network_flow      | <ip> | <ip> | <domain>
    risk_correlation  | <risk_object>

``observation_key_columns`` comes from the per-rule schema
(:mod:`app.services.rule_schema_resolver`): the shipped catalog for ESCU rules,
and a schema derived from the rule's own SPL or ``alert_fields`` for anything
else. Two rules with the same shape therefore key their observations the same
way even though their field names differ (``dest`` vs ``Computer`` vs ``dvc``).

A rule whose schema cannot be resolved falls back to
``entity|<technique>|<digest of the strongest entity keys>`` and, when it has no
entities at all, to ``alert|<id>`` — so an unknown rule can never merge alerts
it knows nothing about.

The key is a *string*, so it is trivially testable and stable across restarts.
Observations are what scoring compares; raw alerts remain the evidence.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

from app.normalizer.extract_keys import (
    PLACEHOLDERS,
    ExtractedKeys,
    Key,
    resolve_payload_value,
)
from app.services.outcome_identity import extract_outcome_discriminator
from app.services.search_window import SearchWindow


@dataclass
class Observation:
    """One atomic attacker action, backed by one or more raw alerts."""

    key: str
    alert_ids: list[str] = field(default_factory=list)
    keys: list[Key] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    users: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    hashes: list[str] = field(default_factory=list)
    process_guids: list[str] = field(default_factory=list)
    process_names: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    registry_keys: list[str] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)
    entity_artifacts: dict[str, list[str]] = field(default_factory=dict)
    techniques: list[str] = field(default_factory=list)
    stories: list[str] = field(default_factory=list)
    kill_chain: list[str] = field(default_factory=list)
    role: str = "general:intrusion"
    rule_names: list[str] = field(default_factory=list)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    time_quality: str = "alert_time_fallback"
    normalizer_version: str = ""
    catalog_version: str = ""
    schema_hash: str = ""
    search_hash: str = ""
    role_family: str = ""
    role_detail: str = ""
    c2_family: str = ""
    search_windows: list[SearchWindow] = field(default_factory=list)

    @property
    def tokens(self) -> set[str]:
        return {k.token for k in self.keys if k.weight > 0}

    def merge(self, other: Observation) -> Observation:
        """Fold another observation with the same key into this one."""
        for alert_id in other.alert_ids:
            if alert_id not in self.alert_ids:
                self.alert_ids.append(alert_id)
        if self.role in {"", "general", "general:intrusion"} and other.role not in {
            "",
            "general",
            "general:intrusion",
        }:
            self.role = other.role
            self.role_family = other.role_family
            self.role_detail = other.role_detail
            self.c2_family = other.c2_family
        existing_windows = {window.window_id: index for index, window in enumerate(self.search_windows)}
        for window in other.search_windows:
            existing_index = existing_windows.get(window.window_id)
            if existing_index is None:
                existing_windows[window.window_id] = len(self.search_windows)
                self.search_windows.append(window)
                continue
            existing = self.search_windows[existing_index]
            self.search_windows[existing_index] = replace(
                existing,
                alert_ids=tuple(sorted(set(existing.alert_ids) | set(window.alert_ids))),
            )
        seen_tokens = {k.token for k in self.keys}
        for key in other.keys:
            if key.token not in seen_tokens:
                seen_tokens.add(key.token)
                self.keys.append(key)
            else:  # keep the strongest weight for the shared token
                for existing in self.keys:
                    if existing.token == key.token and key.weight > existing.weight:
                        self.keys[self.keys.index(existing)] = Key(
                            kind=key.kind,
                            value=key.value,
                            weight=key.weight,
                            origins=tuple(sorted(set(existing.origins) | set(key.origins))),
                            alias=existing.alias or key.alias,
                        )
                        break
        for kind, values in other.entity_artifacts.items():
            bucket = self.entity_artifacts.setdefault(kind, [])
            for value in values:
                if value not in bucket:
                    bucket.append(value)
        for attr in (
            "hosts",
            "users",
            "ips",
            "domains",
            "hashes",
            "process_guids",
            "process_names",
            "urls",
            "files",
            "registry_keys",
            "commands",
            "techniques",
            "stories",
            "kill_chain",
            "rule_names",
        ):
            bucket: list[str] = getattr(self, attr)
            for value in getattr(other, attr):
                if value not in bucket:
                    bucket.append(value)
        self_confirmed = self.time_quality == "first_event"
        other_confirmed = other.time_quality == "first_event"
        if self_confirmed == other_confirmed:
            if other.first_seen and (self.first_seen is None or other.first_seen < self.first_seen):
                self.first_seen = other.first_seen
            if other.last_seen and (self.last_seen is None or other.last_seen > self.last_seen):
                self.last_seen = other.last_seen
        elif other_confirmed:
            self.first_seen = other.first_seen
            self.last_seen = other.last_seen
            self.time_quality = "first_event"
        return self

    @property
    def time_quality_ok(self) -> bool:
        return self.time_quality == "first_event"


def parse_time(value: Any) -> datetime | None:
    """Parse the payload's ISO-ish timestamps (``…T19:53:51+0330``)."""
    if value in (None, "", "null"):
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    text = str(value).strip()
    if not text:
        return None
    # Normalise ``+0330`` → ``+03:30`` and a space separator to ``T``.
    text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text.replace(" ", "T", 1))
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


#: Leaf names that carry a process GUID. When a key column of this shape has no
#: value in the payload the extracted GUIDs stand in for it: older credential
#: dumping rules emit only ``process_guid`` / ``parent_process_guid``.
_GUID_LEAVES = frozenset(
    {
        "process_guid",
        "guid",
        "sourceprocessguid",
        "targetprocessguid",
        "parentprocessguid",
        "parent_process_guid",
    }
)

#: Leaf names that name the machine the event happened on.
_HOST_LEAVES = frozenset({"host", "dest", "dvc", "computer", "hostname", "host_name", "orig_host"})

#: Leaf names that name the account behind the event.
_USER_LEAVES = frozenset({"user", "src_user", "srcuser", "username", "target_user", "caller_user_name"})


def _payload_value(lp: Mapping[str, Any], name: str) -> Any:
    """Resolve a key column using the shared exact-dotted-path contract."""
    values = resolve_payload_value(lp, name, include_declared_sections=True)
    if not values:
        return None
    return values[0] if len(values) == 1 else list(values)


def _clean_key_value(value: Any) -> str:
    """Normalise one key part: lowercase, no braces/quotes, no placeholders."""
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        value = value[0] if value else ""
    text = str(value).strip().strip("\"'").strip("{}").strip()
    text = " ".join(text.split())
    if not text or text.lower() in PLACEHOLDERS:
        return ""
    return text.lower()


def _key_column_value(column: str, lp: Mapping[str, Any], extracted: ExtractedKeys) -> str:
    """Resolve one ``observation_key_columns`` entry for this alert."""
    text = _clean_key_value(_payload_value(lp, column))
    if text:
        return text

    leaf = column.rsplit(".", 1)[-1].lower()
    if leaf in _GUID_LEAVES:
        guids = sorted(extracted.process_guids)
        if not guids:
            return ""
        return _clean_key_value(guids[-1] if leaf.startswith("target") else guids[0])
    if leaf in _HOST_LEAVES:
        return _clean_key_value(extracted.primary_host)
    if leaf in _USER_LEAVES:
        return _clean_key_value(extracted.users[0]) if extracted.users else ""
    return ""


#: Hard ceiling on a graph dedup key. The API's correlation contract caps
#: ``observation_id`` at 512 characters (``CorrelationObservation`` in
#: ``services/api/app/api/v1/endpoints/cases.py``); exceeding it rejects the
#: *whole* bundle with a 422, so no case is created for any alert in it.
MAX_OBSERVATION_KEY_CHARS = 512

#: Hex characters of the sha256 suffix that replaces the truncated key tail.
_KEY_HASH_CHARS = 16

def bounded_key(key: str, *, limit: int = MAX_OBSERVATION_KEY_CHARS) -> str:
    """Bound a dedup key to the API contract without losing its identity.

    A file identity is not always one digest: ``process_hash`` can carry every
    hash of the file on separate lines (``sha1=…,md5=…,sha256=…,imphash=…``).
    Concatenated into ``file|<host>|<that blob>`` the key ran past the 512-char
    contract and the case bundle was rejected.

    The truncated form keeps a readable prefix and appends a stable
    ``|#<sha256 prefix>`` taken from the *full* key, so two alerts still share an
    observation exactly when they did before — distinct keys never collapse
    into one just because they share a prefix.
    """
    if len(key) <= limit:
        return key
    digest = hashlib.sha256(key.encode()).hexdigest()[:_KEY_HASH_CHARS]
    tail = f"|#{digest}"
    # Collapse the multi-line digest blob: the bounded key is printed on one
    # timeline line, so a newline in it would break the case comment.
    head = " ".join(key[: limit - len(tail)].split()).rstrip("|,;").rstrip()
    return f"{head}{tail}"


def observation_signature(
    llm_payload: Mapping[str, Any],
    extracted: ExtractedKeys,
    *,
    alert_id: str,
) -> str:
    """Graph-dedup key for one alert (doc §4.2), bounded for the case contract."""
    return bounded_key(_unbounded_signature(llm_payload, extracted, alert_id=alert_id))


def _unbounded_signature(
    llm_payload: Mapping[str, Any],
    extracted: ExtractedKeys,
    *,
    alert_id: str,
) -> str:
    """Derive the raw graph-dedup key for one alert (doc §4.2).

    The key is the rule's declared ``observation_key_columns`` — the columns its
    own search returns, in the order the catalog chose for its observation
    shape. Nothing here knows about LSASS, SMB shares or signed-app hashes: a
    new rule gets the right identity the moment its schema is known, and two
    rules that describe the same action agree because they share a shape.

    A column with no value is dropped from the key rather than replaced with a
    placeholder, so a payload missing ``TargetProcessGUID`` still dedups on
    host + source GUID instead of splitting into one observation per alert.
    """
    technique = extracted.techniques[0] if extracted.techniques else ""

    columns = extracted.schema_key_columns
    if columns:
        parts = [value for value in (_key_column_value(c, llm_payload, extracted) for c in columns) if value]
        if parts:
            shape = extracted.observation_shape or "entity"
            outcome = extract_outcome_discriminator(llm_payload)
            suffix = f"|outcome:{outcome}" if outcome else ""
            return f"{shape}|{'|'.join(parts)}{suffix}"

    # Fallback for a rule whose schema could not be resolved at all: technique +
    # the strongest non-guid entity keys. GUIDs are excluded because an
    # unkeyed GUID would make every single alert its own observation.
    strong = sorted(
        k.token
        for k in extracted.keys
        if k.kind != "process_guid" and k.weight >= 2 and not k.alias
    )
    if strong:
        digest = hashlib.sha1("|".join(strong).encode()).hexdigest()[:16]
        return f"entity|{technique}|{digest}"

    # No entities at all (RBA threshold notables): never merge with anything.
    return f"alert|{alert_id}"


def build_observation(
    llm_payload: Mapping[str, Any],
    extracted: ExtractedKeys,
    *,
    alert_id: str,
    role: str = "general:intrusion",
) -> Observation:
    """Build a single-alert observation."""
    event_dt = parse_time(extracted.event_time)
    alert_dt = parse_time(extracted.alert_time)
    observed = event_dt or alert_dt
    search_windows: list[SearchWindow] = []
    time_window = llm_payload.get("time_window")
    if isinstance(time_window, Mapping):
        search_windows.append(
            SearchWindow(
                earliest=(
                    str(time_window.get("earliest"))
                    if time_window.get("earliest") not in (None, "")
                    else None
                ),
                latest=(
                    str(time_window.get("latest"))
                    if time_window.get("latest") not in (None, "")
                    else None
                ),
                search_time=(
                    str(time_window.get("search_time"))
                    if time_window.get("search_time") not in (None, "")
                    else None
                ),
                source=str(time_window.get("source") or "unknown"),
                rule_name=str(llm_payload.get("rule_name") or ""),
                normalizer_version=extracted.normalizer_version,
                alert_ids=(str(alert_id),),
            )
        )
    return Observation(
        key=observation_signature(llm_payload, extracted, alert_id=alert_id),
        alert_ids=[alert_id],
        keys=list(extracted.keys),
        hosts=list(extracted.hosts),
        users=list(extracted.users),
        ips=list(extracted.ips),
        domains=list(extracted.domains),
        hashes=list(extracted.hashes),
        process_guids=list(extracted.process_guids),
        process_names=list(extracted.process_names),
        urls=list(extracted.urls),
        files=list(extracted.files),
        registry_keys=list(extracted.registry_keys),
        commands=list(extracted.commands),
        entity_artifacts={
            kind: list(values) for kind, values in extracted.entity_artifacts.items()
        },
        techniques=list(extracted.techniques),
        stories=list(extracted.stories),
        kill_chain=list(extracted.kill_chain),
        role=role,
        rule_names=[extracted.rule_name] if extracted.rule_name else [],
        first_seen=observed,
        last_seen=observed,
        time_quality=extracted.time_quality,
        normalizer_version=extracted.normalizer_version,
        catalog_version=extracted.catalog_version,
        schema_hash=extracted.schema_hash,
        search_hash=extracted.search_hash,
        role_family=extracted.role_family,
        role_detail=extracted.role_detail,
        c2_family=extracted.c2_family,
        search_windows=search_windows,
    )


def group_observations(observations: Iterable[Observation]) -> list[Observation]:
    """Merge observations that share a signature; return a stable ordering."""
    merged: dict[str, Observation] = {}
    for observation in observations:
        current = merged.get(observation.key)
        if current is None:
            merged[observation.key] = observation
        else:
            merged[observation.key] = current.merge(observation)
    return sorted(merged.values(), key=lambda o: (o.first_seen or datetime.min.replace(tzinfo=UTC), o.key))


__all__ = [
    "MAX_OBSERVATION_KEY_CHARS",
    "Observation",
    "bounded_key",
    "build_observation",
    "group_observations",
    "observation_signature",
    "parse_time",
]
