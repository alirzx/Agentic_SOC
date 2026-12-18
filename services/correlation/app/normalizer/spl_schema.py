"""Derive a rule's output schema from its SPL — pure, stdlib only.

Why this exists
---------------
The correlation engine needs to know what a Splunk saved search *emits* before it
can decide which of those columns identify an observation. Two very different
callers need that answer:

* ``app/scripts/build_rule_catalog.py`` — offline, over the whole
  ``security_content`` checkout (2181 rules), producing the shipped catalog;
* ``app/services/rule_schema_resolver.py`` — at runtime, for a rule that shows
  up in an alert but is not in the catalog yet (a customer's own search, a
  Splunk ES risk rule, a rule added after the catalog was generated). Those
  alerts carry ``llm_payload.rule.spl`` and ``llm_payload.alert_fields``, which
  is enough to derive the same schema on the spot.

Keeping one implementation means the runtime and the offline catalog cannot
disagree about what the same SPL returns.

What "output schema" means here
-------------------------------
The columns the pipeline actually returns after ``tstats``/``stats``/``table``/
``rename``/``eval``/``rex``/``lookup``/``spath``/``iplocation`` and the
``drop_dm_object_name`` macro. The parser is deliberately conservative: when a
command can invent an arbitrary schema (``inputlookup``, ``join``, ``append``),
the result is marked ``output_fields_known=False`` instead of guessing.

It is field-name based on purpose. At runtime the *values* are available too, so
:func:`derive_schema` falls back to value shape for columns the taxonomy does
not know (a GUID in an oddly named field is still a process GUID).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

#: Bumped when the derivation rules change. The catalog records it per row, so a
#: re-derivation can be told apart from a security_content update.
SCHEMA_VERSION = "2"

#: Canonical entity kinds shared by schema derivation, extraction, persistence,
#: graph projection, and catalog validation.
ENTITY_KINDS: tuple[str, ...] = (
    "host",
    "user",
    "ip",
    "domain",
    "hash",
    "process_guid",
    "process_name",
    "url",
    "file",
    "registry",
    "command",
    "user_agent",
    "signature",
    "email_address",
    "email_subject",
    "service",
    "registry_value",
    "cloud_resource",
    "certificate",
)

#: The complete ``threat_objects[].type`` vocabulary in the pinned 2181-rule
#: Splunk security_content corpus. Unknown types are never guessed into a
#: correlation kind; the catalog coverage test must be updated deliberately.
THREAT_OBJECT_TYPE_KINDS: dict[str, str] = {
    "bucket_name": "cloud_resource",
    "certificate_serial": "certificate",
    "command": "command",
    "dns_query": "domain",
    "domain": "domain",
    "email_address": "email_address",
    "email_subject": "email_subject",
    "file_hash": "hash",
    "file_name": "file",
    "file_path": "file",
    "http_user_agent": "user_agent",
    "ip_address": "ip",
    "parent_process": "process_name",
    "parent_process_name": "process_name",
    "process": "process_name",
    "process_hash": "hash",
    "process_name": "process_name",
    "registry_path": "registry",
    "registry_value_data": "registry_value",
    "registry_value_name": "registry_value",
    "registry_value_text": "registry_value",
    "service": "service",
    "signature": "signature",
    "system": "host",
    "tls_hash": "hash",
    "url": "url",
    "user": "user",
}


def kind_from_threat_object_type(value: Any) -> str | None:
    """Return the canonical entity kind declared by a threat-object type."""
    return THREAT_OBJECT_TYPE_KINDS.get(str(value or "").strip().lower())


QUOTE_CHARS = frozenset({"'", '"', "`"})

#: A Splunk field name: letters/digits/underscore plus the characters ESCU rules
#: actually emit (``user.groups{}``, ``annotations.mitre_attack.mitre_tactic``,
#: ``sourceIPs{}``).
_IDENT = r"[A-Za-z_][A-Za-z0-9_.${}\[\]@-]*"

_WORD_RE = re.compile(r"[^\s,]+")
_RENAME_RE = re.compile(
    rf'(?P<old>"{_IDENT}"|{_IDENT})\s+[Aa][Ss]\s+(?P<new>"{_IDENT}"|{_IDENT})'
)
_EVAL_RE = re.compile(rf"(?<![\w.$])({_IDENT})\s*=")
_REX_RE = re.compile(r"\(\?P?<([A-Za-z_]\w*)>")
_SPATH_RE = re.compile(r'output\s*=\s*"?(?P<name>[A-Za-z_][\w.]*)"?', re.IGNORECASE)
_DM_NAME_RE = re.compile(r"datamodel\s*=\s*([\w.]+)", re.IGNORECASE)
_DROP_DM_RE = re.compile(r'drop_dm_object_name\(\s*["\']?([\w.]+)["\']?\s*\)', re.IGNORECASE)

_GUID_RE = re.compile(
    r"^\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?$",
    re.IGNORECASE,
)
_HASH_RE = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$", re.IGNORECASE)
_FQDN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)

_AGG_FUNCS = frozenset(
    {
        "count",
        "dc",
        "distinct_count",
        "sum",
        "avg",
        "mean",
        "min",
        "max",
        "values",
        "list",
        "earliest",
        "latest",
        "first",
        "last",
        "stdev",
        "stdevp",
        "var",
        "varp",
        "median",
        "mode",
        "range",
        "perc",
        "exactperc",
        "upperperc",
        "estimate",
        "rate",
        "sumsq",
    }
)

_STATS_COMMANDS = frozenset(
    {"stats", "eventstats", "streamstats", "chart", "timechart", "sistats", "mstats", "geostats"}
)
_TSTATS_COMMANDS = frozenset({"tstats", "from"})

#: Data models whose ``src``/``dest`` are addresses, not hostnames.
_NETWORK_DM_ROOTS = frozenset(
    {
        "Web",
        "Network_Traffic",
        "Network_Resolution",
        "Intrusion_Detection",
        "Certificates",
        "Netflow",
        "Stream",
    }
)

#: Leaf field name -> entity kind. Deliberately about *names*, because that is
#: all the SPL tells us; values are classified by shape at runtime.
FIELD_KINDS: dict[str, str] = {}


def _register(kind: str, names: Iterable[str]) -> None:
    for name in names:
        FIELD_KINDS[name] = kind


_register(
    "host",
    (
        "dest",
        "dest_host",
        "dest_nt_host",
        "destnthost",
        "dvc",
        "dvc_host",
        "dvchost",
        "host",
        "hostname",
        "host_name",
        "computer",
        "computername",
        "workstation",
        "workstationname",
        "devicename",
        "devicehostname",
        "device_name",
        "orig_host",
        "src_host",
        "src_nt_host",
        "srchost",
        "netbios",
        "nbt_host",
        "endpoint",
        "node",
        "asset",
        "server",
        "client_host",
        "agent_host",
        "cluster_name",
        "pod",
        "pod_name",
        "container_name",
        "target_hosts",
        "dcname",
    ),
)
_register(
    "user",
    (
        "user",
        "username",
        "user_name",
        "userid",
        "user_id",
        "src_user",
        "srcuser",
        "src_user_name",
        "dest_user",
        "destuser",
        "dest_user_name",
        "subjectusername",
        "targetusername",
        "subject_user_name",
        "target_user_name",
        "caller_user_name",
        "account",
        "accountname",
        "account_name",
        "source_account",
        "alternateid",
        "alternate_id",
        "owner",
        "identity",
        "identity_arn",
        "user_arn",
        "arn",
        "upn",
        "mail",
        "email",
        "principal",
        "principal_name",
        "service_account",
        "session_user",
        "securityid",
        "subjectusersid",
        "targetusersid",
    ),
)
_register(
    "ip",
    (
        "src_ip",
        "srcip",
        "source_ip",
        "sourceip",
        "sourceips",
        "src_ipv4",
        "src_ipv6",
        "dest_ip",
        "destip",
        "dst_ip",
        "dstip",
        "destination_ip",
        "daddr",
        "saddr",
        "ip",
        "ipaddr",
        "ipaddress",
        "ip_address",
        "network_address",
        "source_network_address",
        "client_ip",
        "clientip",
        "remote_ip",
        "remoteip",
        "peer_ip",
        "answer",
        "resolved_ip",
        "threat_object",
    ),
)
_register(
    "domain",
    (
        "query",
        "dns_query",
        "domain",
        "dest_domain",
        "src_domain",
        "fqdn",
        "host_domain",
        "site",
        "zone",
        "realm",
    ),
)
_register(
    "url",
    (
        "url",
        "uri",
        "request_uri",
        "http_url",
        "dest_url",
        "src_url",
        "referer",
        "referrer",
        "http_referrer",
        "request_url",
        "full_url",
    ),
)
_register(
    "hash",
    (
        "hash",
        "file_hash",
        "process_hash",
        "sha1",
        "sha256",
        "sha512",
        "md5",
        "imphash",
        "file_md5",
        "file_sha1",
        "file_sha256",
        "file_imphash",
        "digest",
        "checksum",
        "hashes",
    ),
)
_register(
    "process_guid",
    (
        "process_guid",
        "processguid",
        "parent_process_guid",
        "parentprocessguid",
        "sourceprocessguid",
        "source_process_guid",
        "targetprocessguid",
        "target_process_guid",
        "guid",
    ),
)
_register(
    "process_name",
    (
        "process_name",
        "process",
        "image",
        "sourceimage",
        "targetimage",
        "parent_process_name",
        "parent_process",
        "original_file_name",
        "process_path",
        "parent_process_path",
        "process_exec",
        "parent_process_exec",
        "app",
        "application",
        "exe",
    ),
)
_register(
    "file",
    (
        "file_name",
        "filename",
        "file_path",
        "targetfilename",
        "relative_target_name",
        "relativetargetname",
        "share_name",
        "sharename",
        "object",
        "objectname",
        "object_name",
    ),
)
_register(
    "registry",
    (
        "registry_path",
        "reg_key_name",
        "target_object",
        "registry_key_name",
    ),
)
_register(
    "command",
    (
        "command",
        "commands",
        "commandline",
        "command_line",
        "cmdline",
        "process_command_line",
        "parent_commandline",
        "target_commandline",
    ),
)
_register(
    "user_agent",
    ("user_agent", "http_user_agent", "useragent", "clientapplication"),
)
_register("signature", ("signature", "signature_id", "filtername"))
_register("email_address", ("recipient", "email_address", "sender_address", "reply_to_address"))
_register("email_subject", ("subject", "email_subject"))
_register("service", ("service", "service_name", "servicename", "display_name"))
_register(
    "registry_value",
    ("registry_value", "registry_value_name", "registry_value_data", "registry_value_text"),
)
_register("cloud_resource", ("bucket", "bucket_name", "bucketname", "container_file_name"))
_register("certificate", ("ssl_serial", "certificate_serial"))

#: Every entity kind this module can assign.
KINDS = frozenset(ENTITY_KINDS)

#: Kind priority used to build an observation key when the shape does not name
#: its columns explicitly.
GENERIC_PRIORITY = ("host", "user", "ip", "domain", "hash", "process_guid", "url", "file")

#: Kinds that describe *where* an action went rather than which action it was.
#: A URL carries the request path, which is routinely a per-request token (CRL /
#: OCSP blobs, cache busters): keying on it turned one rule's 161 alerts into 161
#: observations instead of ~76, and dissolved the campaign they belonged to. A
#: URL is therefore used as a key column only when the rule has no endpoint
#: column at all.
FALLBACK_KEY_KINDS = frozenset({"url"})

#: Per-kind preference for *which* of several same-kind columns belongs in a key.
#: ``stats ... BY parent_process_guid process_guid`` emits the parent first; the
#: rule's own process identity is the child GUID, so the order here matters.
KIND_PREFERENCE: dict[str, tuple[str, ...]] = {
    "host": (
        "dest",
        "dvc",
        "dest_nt_host",
        "computer",
        "hostname",
        "host",
        "src_host",
        "cluster_name",
    ),
    "user": (
        "user",
        "username",
        "src_user",
        "targetusername",
        "subjectusername",
        "user_id",
        "caller_user_name",
    ),
    "ip": (
        "src_ip",
        "dest_ip",
        "src",
        "dest",
        "source_ip",
        "destination_ip",
        "answer",
        "daddr",
        "saddr",
        "ip",
    ),
    "domain": ("query", "domain", "dest_domain", "fqdn", "dns_query"),
    "url": ("url", "uri", "request_uri", "http_url", "dest_url"),
    "hash": ("process_hash", "file_hash", "sha256", "sha1", "md5", "imphash", "hash"),
    "process_guid": (
        "process_guid",
        "sourceprocessguid",
        "targetprocessguid",
        "parent_process_guid",
        "guid",
    ),
    "process_name": (
        "process_name",
        "process",
        "image",
        "sourceimage",
        "targetimage",
        "original_file_name",
        "parent_process_name",
    ),
}

#: How many columns of a kind a single key may carry. More than this turns the
#: key into a fingerprint of the whole event instead of the action's identity.
KIND_LIMIT: dict[str, int] = {
    "host": 1,
    "user": 1,
    "ip": 2,
    "domain": 1,
    "url": 1,
    "hash": 1,
    "process_guid": 1,
    "process_name": 1,
    "file": 2,
}

#: Ordered columns per observation shape. Bare names are matched on the field's
#: leaf (``RelativeTargetName``); kind names expand to every column of that kind.
SHAPE_KEY_COLUMNS: dict[str, tuple[str, ...]] = {
    "smb_write": ("host", "user", "RelativeTargetName", "ShareName"),
    "process_injection": ("host", "SourceProcessGUID", "TargetProcessGUID"),
    "file_identity": ("host", "hash"),
    # Only kinds and explicit column names may appear here: a field name like
    # ``src_ip`` is not a kind, and listing it silently dropped every rule whose
    # address column is called ``src``.
    "network_flow": ("ip", "domain", "host", "url"),
    "process_exec": ("host", "process_guid", "process_name"),
    "account_activity": ("host", "user", "ip"),
    "host_activity": ("host", "user"),
    "registry_activity": ("host", "user", "registry"),
    "risk_correlation": ("risk_object",),
    "generic": GENERIC_PRIORITY,
}

MAX_KEY_COLUMNS = 5


# ────────────────────────────────────────────────────────────────────────────
# SPL scanning helpers
# ────────────────────────────────────────────────────────────────────────────


def _has_closing_quote(text: str, start: int) -> bool:
    """Whether the quote at ``start`` is balanced later in ``text``.

    SPL regexes routinely carry an unmatched quote (``[^\\"]``), and treating
    that quote as opening a string swallowed the rest of the pipeline. A quote
    with no partner is literal text, not a delimiter.
    """
    quote = text[start]
    index = start + 1
    while index < len(text):
        if text[index] == "\\":
            index += 2
            continue
        if text[index] == quote:
            return True
        index += 1
    return False


def _scan(text: str) -> list[tuple[int, bool]]:
    """Per-character ``(bracket_depth, inside_quote)`` state for an SPL string."""
    state: list[tuple[int, bool]] = []
    quote: str | None = None
    depth = 0
    index = 0
    while index < len(text):
        char = text[index]
        if quote is not None:
            if char == "\\" and index + 1 < len(text):
                state.append((depth, True))
                state.append((depth, True))
                index += 2
                continue
            state.append((depth, True))
            if char == quote:
                quote = None
            index += 1
            continue
        if char in QUOTE_CHARS and _has_closing_quote(text, index):
            quote = char
            state.append((depth, True))
            index += 1
            continue
        if char in "([{":
            depth += 1
            state.append((depth, True))
            index += 1
            continue
        if char in ")]}":
            depth = max(0, depth - 1)
            state.append((depth, True))
            index += 1
            continue
        state.append((depth, depth > 0))
        index += 1
    return state


def _mask(text: str) -> list[bool]:
    """Mark characters that are *not* at the top level of an SPL expression."""
    return [quoted for _, quoted in _scan(text)]


def split_pipeline(search: str) -> list[str]:
    """Split an SPL string on top-level ``|`` (quotes and brackets respected)."""
    parts: list[str] = []
    buffer: list[str] = []
    for char, (depth, quoted) in zip(search, _scan(search), strict=True):
        if char == "|" and depth == 0 and not quoted:
            parts.append("".join(buffer))
            buffer = []
        else:
            buffer.append(char)
    parts.append("".join(buffer))
    return [part.strip() for part in parts if part.strip()]


def _strip_quotes(value: str) -> str:
    text = value.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in QUOTE_CHARS:
        return text[1:-1]
    return text.strip("\"'")


def leaf(name: str) -> str:
    """Last segment of a dotted field name, normalised for taxonomy lookup."""
    tail = name.rsplit(".", 1)[-1]
    return re.sub(r"[^a-z0-9_]", "", tail.lower())


def dedupe(values: Iterable[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for value in values:
        if value and value not in seen:
            seen.add(value)
            out.append(value)
    return out


def _first_word(command: str) -> str:
    match = re.match(r"\S+", command)
    return match.group(0) if match else ""


def _top_level_word_positions(text: str, word: str) -> list[re.Match[str]]:
    mask = _mask(text)
    return [
        match
        for match in re.finditer(rf"(?i)\b{re.escape(word)}\b", text)
        if not mask[match.start()]
    ]


def _first_top_level_of(text: str, words: Iterable[str]) -> int | None:
    best: int | None = None
    for word in words:
        positions = _top_level_word_positions(text, word)
        if positions and (best is None or positions[0].start() < best):
            best = positions[0].start()
    return best


def _looks_like_agg(token: str) -> bool:
    name = token.split("(", 1)[0].lower()
    return name in _AGG_FUNCS and (token.lower() == name or token.endswith(")"))


def _agg_names(spec: str) -> list[str]:
    """Aggregate output names from the pre-``by`` half of a stats/tstats command."""
    mask = _mask(spec)
    tokens = [(match.group(0), match.start()) for match in _WORD_RE.finditer(spec)]
    names: list[str] = []
    index = 0
    while index < len(tokens):
        token, position = tokens[index]
        if mask[position]:
            index += 1
            continue
        if token.lower() == "as":
            index += 1
            continue
        if index + 2 < len(tokens) and tokens[index + 1][0].lower() == "as":
            names.append(_strip_quotes(tokens[index + 2][0]))
            index += 3
            continue
        if _looks_like_agg(token):
            names.append(token.strip()[:120])
        index += 1
    return dedupe(names)


def _by_names(tail: str) -> list[str]:
    out: list[str] = []
    for match in _WORD_RE.finditer(tail):
        token = _strip_quotes(match.group(0).strip().rstrip(","))
        if token and token not in {"(", ")"} and re.fullmatch(_IDENT, token):
            out.append(token)
    return dedupe(out)


def _stats_parts(body: str) -> tuple[list[str], list[str]]:
    positions = _top_level_word_positions(body, "by")
    if not positions:
        return _agg_names(body), []
    by = positions[-1]
    return _agg_names(body[: by.start()]), _by_names(body[by.end() :])


def _field_tokens(body: str) -> list[str]:
    out: list[str] = []
    for match in _WORD_RE.finditer(body):
        token = _strip_quotes(match.group(0).strip().rstrip(","))
        if token and re.fullmatch(_IDENT, token):
            out.append(token)
    return dedupe(out)


def _apply_rename(fields: list[str], body: str) -> list[str]:
    result = list(fields)
    for match in _RENAME_RE.finditer(body):
        old = _strip_quotes(match.group("old"))
        new = _strip_quotes(match.group("new"))
        if old in result:
            result[result.index(old)] = new
        elif new not in result:
            # Renaming an unknown field still makes it part of the output.
            result.append(new)
    return dedupe(result)


def _eval_names(body: str) -> list[str]:
    mask = _mask(body)
    return dedupe(
        match.group(1) for match in _EVAL_RE.finditer(body) if not mask[match.start()]
    )


def _rex_names(body: str) -> list[str]:
    return dedupe(_REX_RE.findall(body))


def _lookup_outputs(body: str) -> list[str]:
    mask = _mask(body)
    tokens = [(match.group(0), match.start()) for match in _WORD_RE.finditer(body)]
    out: list[str] = []
    active = False
    index = 0
    while index < len(tokens):
        token, position = tokens[index]
        low = token.lower()
        if low in {"output", "outputnew"} and not mask[position]:
            active = True
            index += 1
            continue
        if active:
            if index + 2 < len(tokens) and tokens[index + 1][0].lower() == "as":
                out.append(_strip_quotes(tokens[index + 2][0]))
                index += 3
                continue
            out.append(_strip_quotes(token.rstrip(",")))
        index += 1
    return dedupe(name for name in out if re.fullmatch(_IDENT, name))


def _spath_output(body: str) -> list[str]:
    match = _SPATH_RE.search(body)
    return [match.group("name")] if match else []


def _drop_dm_prefix(fields: list[str], prefix: str) -> list[str]:
    """``drop_dm_object_name(Processes)`` turns ``Processes.dest`` into ``dest``."""
    marker = f"{prefix}."
    return dedupe(field[len(marker) :] if field.startswith(marker) else field for field in fields)


def _iplocation_fields(body: str) -> list[str]:
    """Columns ``iplocation`` adds; only the default all-fields form is common."""
    prefix_match = re.search(r"prefix\s*=\s*\"?([A-Za-z0-9_]+)\"?", body, re.IGNORECASE)
    prefix = prefix_match.group(1) if prefix_match else ""
    names = ("City", "Country", "Region", "lat", "lon", "Continent")
    return [f"{prefix}{name}" for name in names]


@dataclass
class SearchAnalysis:
    """What a rule's SPL emits, and how sure the parser is about it."""

    fields: list[str] = field(default_factory=list)
    known: bool = False
    data_models: list[str] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)
    opaque: list[str] = field(default_factory=list)


def _subsearch_body(body: str) -> str | None:
    """The text inside the first top-level ``[ ... ]`` group, if any."""
    start = body.find("[")
    if start < 0:
        return None
    depth = 0
    for index in range(start, len(body)):
        char = body[index]
        if char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
            if depth == 0:
                return body[start + 1 : index]
    return None


def analyse_search(search: str) -> SearchAnalysis:
    """Track the output field set through an SPL pipeline.

    The last *schema-determining* command decides the output, not the first one:
    a search that reads a lookup and then projects ``table a, b`` emits exactly
    ``a, b``. ``known`` therefore compares the position of the last projection
    with the position of the last construct that can invent columns (a join's
    right side, an append, a bare ``inputlookup``, ``table *``).

    ``join``/``append``/``appendcols`` used to invalidate the whole search. When
    their subsearch is itself analysable the output is the union of both sides,
    which is what ESCU's ``tstats ... | join [tstats ... | fields a b]`` pattern
    relies on.
    """
    analysis = SearchAnalysis()
    fields: list[str] = []
    known_at: int | None = None
    opaque_at: int | None = None

    def mark_opaque(index: int, name: str) -> None:
        nonlocal opaque_at
        analysis.opaque.append(name)
        opaque_at = index

    for index, command in enumerate(split_pipeline(search)):
        word = _first_word(command)
        if not word:
            continue
        low = word.lower()
        body = command[len(word) :].strip()

        if command.startswith("`"):
            macro = command.strip().strip("`").strip()
            macro_name = macro.split("(", 1)[0]
            analysis.commands.append(f"macro:{macro_name}")
            drop = _DROP_DM_RE.search(macro)
            if drop:
                fields = _drop_dm_prefix(fields, drop.group(1))
            continue

        analysis.commands.append(low)

        if low in _TSTATS_COMMANDS:
            analysis.data_models.extend(_DM_NAME_RE.findall(body))
            cut = _first_top_level_of(body, ("from", "where"))
            agg_spec = body[:cut] if cut is not None else body
            by_positions = _top_level_word_positions(body, "by")
            by = _by_names(body[by_positions[-1].end() :]) if by_positions else []
            fields = dedupe(by + _agg_names(agg_spec))
            if "*" in fields:
                fields = [name for name in fields if name != "*"]
                mark_opaque(index, "tstats_all")
            else:
                known_at = index
        elif low in _STATS_COMMANDS:
            aggregates, by = _stats_parts(body)
            if low in {"eventstats", "streamstats"}:
                # Adds columns to whatever the search already returns; it does
                # not decide the output set on its own.
                fields = dedupe(fields + by + aggregates)
            elif "*" in aggregates or "*" in by:
                # ``stats values(*) as * by attackId`` is every field plus a:
                # the wide projection every AppDynamics/Secure-App rule uses.
                fields = dedupe(by + [name for name in aggregates if name != "*"])
                mark_opaque(index, "stats_all")
            else:
                fields = dedupe(by + aggregates)
                known_at = index
        elif low == "table":
            tokens = _field_tokens(body)
            if re.search(r"(^|[\s,])\*(?:[\s,]|$)", body):
                # ``table a, *`` is every field plus a: nothing is known.
                fields = [name for name in tokens if name != "*"]
                mark_opaque(index, "table_all")
            else:
                fields = tokens
                known_at = index
        elif low == "fields":
            stripped = body.lstrip()
            if stripped.startswith("+"):
                fields = dedupe(fields + _field_tokens(stripped[1:]))
            elif stripped.startswith("-"):
                removed = set(_field_tokens(stripped[1:]))
                fields = [name for name in fields if name not in removed]
            else:
                tokens = _field_tokens(stripped)
                if re.search(r"(^|[\s,])\*(?:[\s,]|$)", stripped):
                    fields = [name for name in tokens if name != "*"]
                    mark_opaque(index, "fields_all")
                else:
                    fields = tokens
                    known_at = index
        elif low == "rename":
            fields = _apply_rename(fields, body)
        elif low == "eval":
            fields = dedupe(fields + _eval_names(body))
        elif low == "rex":
            fields = dedupe(fields + _rex_names(body))
        elif low == "lookup":
            fields = dedupe(fields + _lookup_outputs(body))
        elif low == "spath":
            fields = dedupe(fields + _spath_output(body))
        elif low in {"iplocation", "geoip"}:
            fields = dedupe(fields + _iplocation_fields(body))
        elif low == "transaction":
            fields = dedupe(fields + ["duration", "eventcount"])
        elif low == "addinfo":
            fields = dedupe(
                fields + ["info_min_time", "info_max_time", "info_sid", "info_search_time"]
            )
        elif low in {"bin", "bucket"}:
            fields = dedupe(fields + _eval_names(body))
        elif low in {"makeresults", "gentimes"}:
            fields = dedupe(fields + ["_time"])
            known_at = index
        elif low in {"inputlookup", "dbinspect", "metadata", "eventcount"}:
            # These can emit an arbitrary schema; do not pretend to know it.
            mark_opaque(index, low)
        elif low in {"append", "appendcols", "join", "appendpipe"}:
            # The output is this side plus the subsearch's columns. That is
            # knowable when the subsearch is analysable (ESCU's tstats+join
            # pattern), and opaque when it is not.
            subsearch = _subsearch_body(body)
            inner = analyse_search(subsearch) if subsearch else None
            if inner is not None and inner.fields and (inner.known or low == "join"):
                fields = dedupe(fields + inner.fields)
            else:
                mark_opaque(index, low)
        # search/where/sort/dedup/head/tail/fillnull/... leave the schema alone.

    analysis.fields = dedupe(fields)
    analysis.known = known_at is not None and (opaque_at is None or known_at > opaque_at)
    return analysis


# ────────────────────────────────────────────────────────────────────────────
# Entity + observation-shape derivation
# ────────────────────────────────────────────────────────────────────────────


def is_network_datamodel(data_models: Iterable[str]) -> bool:
    return any(dm.split(".", 1)[0] in _NETWORK_DM_ROOTS for dm in data_models)


#: Mailbox columns: ``source.address`` / ``destination{}.address`` in the email
#: data sources, and Splunk's own ``from_header_address``.
_MAILBOX_RE = re.compile(r"^(?:source|destination|sender|recipient)(?:\{\})?\.address$", re.IGNORECASE)
_MAILBOX_LEAVES = frozenset({"from_header_address", "reply_to_address", "recipient_address"})
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")
_DIGEST_SUFFIXES = ("_sha256", "_sha1", "_md5", "_imphash", "_hash")
_DIGEST_LEAVES = frozenset({"sha256", "sha1", "md5", "imphash"})


def kind_from_value(value: Any) -> str | None:
    """Entity kind implied by a *value's shape*, or ``None``.

    Only used for columns the name taxonomy does not know. A customer search may
    name its columns anything; a GUID is still a GUID.
    """
    if value is None or isinstance(value, (bool, int, float)):
        return None
    text = str(value).strip()
    if not text or len(text) > 512:
        return None
    if _GUID_RE.match(text):
        return "process_guid"
    candidate = text.strip("[]")
    if candidate.lower().startswith("::ffff:"):
        candidate = candidate[7:]
    try:
        ipaddress.ip_address(candidate)
        return "ip"
    except ValueError:
        pass
    if _HASH_RE.match(text):
        return "hash"
    if _EMAIL_RE.match(text):
        return "user"
    if "://" in text:
        return "url"
    if _FQDN_RE.match(text) and not _GUID_RE.match(text):
        return "domain"
    return None


def field_kind(
    name: str,
    data_models: Iterable[str] = (),
    sample_value: Any = None,
) -> str | None:
    """Entity kind of one emitted column, or ``None`` for a non-entity column.

    ``src``/``source``/``dst``/``destination`` are deliberately not in the static
    table: their meaning depends on the data model. In ``Web``/``Network_*`` they
    are addresses; in ``Risk.All_Risk`` ``source`` is the risk event's source
    *type* (a sourcetype name), and reading it as an IP would put ``adlm`` in a
    case's IP list.
    """
    leaf_name = leaf(name)
    network = is_network_datamodel(data_models)
    if leaf_name in {"src", "source", "dst", "destination"}:
        return "ip" if network else "host"
    if leaf_name == "dest" and network:
        return "ip"
    named = FIELD_KINDS.get(leaf_name)
    if named is not None:
        return named
    # Email rules publish mailboxes as ``source.address`` /
    # ``destination{}.address``: the account behind the alert. The same name in
    # a network data model is an address, so the model decides.
    if _MAILBOX_RE.match(name.strip()) or leaf_name in _MAILBOX_LEAVES:
        return "ip" if network else "user"
    # ``attachment_sha256``, ``payload_md5``, ``file_imphash``: a digest by any
    # other name is still a digest.
    if leaf_name.endswith(_DIGEST_SUFFIXES) or leaf_name in _DIGEST_LEAVES:
        return "hash"
    return kind_from_value(sample_value)


def classify_shape(
    fields: list[str],
    kinds: Mapping[str, str],
    data_models: list[str],
) -> str:
    """Name the *action* the rule describes, which decides its observation key."""
    leaves = {leaf(name) for name in fields}
    kind_values = set(kinds.values())
    dm_roots = {dm.split(".", 1)[0] for dm in data_models}

    if "risk_object" in leaves or "All_Risk" in dm_roots:
        return "risk_correlation"
    if "relativetargetname" in leaves and "sharename" in leaves:
        return "smb_write"
    if "targetimage" in leaves and ({"sourceprocessguid", "targetprocessguid"} & leaves):
        return "process_injection"
    if dm_roots & _NETWORK_DM_ROOTS:
        return "network_flow"
    # A process GUID is the strongest statement a rule can make about *which*
    # action happened, and almost every endpoint rule also emits process_hash.
    # Checking file identity first turned 798 process-execution rules into
    # "file_identity" — the hash identifies the binary, not the action.
    if "process_guid" in kind_values:
        return "process_exec"
    if "hash" in kind_values and "host" in kind_values:
        return "file_identity"
    if "registry" in kind_values and "host" in kind_values:
        return "registry_activity"
    # A user-bearing rule with no host is still about an account (cloud/SaaS
    # rules emit ``user`` and nothing machine-shaped).
    if "user" in kind_values:
        return "account_activity"
    if "host" in kind_values:
        return "host_activity"
    if "ip" in kind_values or "domain" in kind_values:
        # A domain-only rule (an email leaving the tenant, a DNS answer) is still
        # a network action; it has a destination, just no address column.
        return "network_flow"
    return "generic"


def _columns_of_kind(fields: list[str], kinds: Mapping[str, str], kind: str) -> list[str]:
    """Columns of one kind, most-identity-bearing first, capped by kind."""
    preference = KIND_PREFERENCE.get(kind, ())

    def rank(name: str) -> int:
        leaf_name = leaf(name)
        return preference.index(leaf_name) if leaf_name in preference else len(preference)

    ordered = sorted((name for name in fields if kinds.get(name) == kind), key=rank)
    return ordered[: KIND_LIMIT.get(kind, 1)]


def observation_key_columns(
    fields: list[str],
    kinds: Mapping[str, str],
    shape: str,
) -> list[str]:
    """Pick the rule's own columns that build its Observation key."""
    wanted = SHAPE_KEY_COLUMNS.get(shape, GENERIC_PRIORITY)
    out: list[str] = []
    for want in wanted:
        if want in FALLBACK_KEY_KINDS and out:
            continue
        if want in KINDS:
            candidates = _columns_of_kind(fields, kinds, want)
        else:
            target = leaf(want)
            candidates = [name for name in fields if leaf(name) == target]
        for candidate in candidates:
            if candidate not in out:
                out.append(candidate)
        if len(out) >= MAX_KEY_COLUMNS:
            break
    return out[:MAX_KEY_COLUMNS]


@dataclass(frozen=True)
class RuleSchema:
    """What one rule emits, and which of its columns key an Observation."""

    rule_name: str
    output_fields: tuple[str, ...]
    field_kinds: Mapping[str, str]
    observation_shape: str
    observation_key_columns: tuple[str, ...]
    key_columns_by_kind: Mapping[str, tuple[str, ...]]
    threat_object_types: Mapping[str, str] = field(default_factory=dict)
    data_models: tuple[str, ...] = ()
    output_fields_known: bool = True
    #: ``spl`` when derived from the rule's search, ``alert_fields`` when only
    #: the notable's own fields were available, ``content`` for the shipped
    #: catalog, ``operator`` for a hand-written row.
    derived_from: str = "spl"
    #: ``security_content`` | ``runtime`` | ``operator``.
    source: str = "runtime"
    sample_alert_id: str | None = None
    tenant_id: str | None = None
    scope: str = "global"
    role_family: str | None = None
    role_detail: str | None = None
    c2_family: str | None = None
    schema_hash: str = "0" * 64
    source_version: str = "legacy"
    catalog_version: str | None = None
    search_hash: str | None = None
    donor_rule_ids: tuple[str, ...] = ()

    @property
    def has_entities(self) -> bool:
        return bool(self.field_kinds)

    def columns_of_kind(self, kind: str) -> tuple[str, ...]:
        return tuple(self.key_columns_by_kind.get(kind, ()))

    def extraction_hint(self) -> dict[str, Any]:
        """The subset ``extract_keys`` stamps onto ``ExtractedKeys``."""
        return {
            "observation_shape": self.observation_shape,
            "observation_key_columns": self.observation_key_columns,
            "source": self.source,
            "catalog_version": self.catalog_version,
            "search_hash": self.search_hash,
            "schema_hash": self.schema_hash,
            "role_family": self.role_family,
            "role_detail": self.role_detail,
            "c2_family": self.c2_family,
        }

    def identity_fields(self) -> dict[str, list[str]]:
        """``extract_keys``-style identity map built from this schema.

        This is the bridge the engine uses when no operator mapping exists: the
        catalog already knows which columns carry each entity, so a rule is
        mined with **its own** field set instead of one global wildcard.

        Every column of the kind is listed, not just the key columns: key
        selection caps a kind at one or two columns to keep the dedup key
        readable, but mining wants the whole field set (``process_guid`` *and*
        ``parent_process_guid``, ``SourceProcessGUID`` *and*
        ``TargetProcessGUID``).
        """
        mapping: dict[str, list[str]] = {}
        for kind in sorted(KINDS):
            columns = [name for name, column_kind in self.field_kinds.items() if column_kind == kind]
            if columns:
                mapping[f"{kind}_fields"] = columns
        return mapping


def derive_schema(
    rule_name: str,
    *,
    spl: str | None = None,
    alert_fields: Mapping[str, Any] | None = None,
    security_domain: str | None = None,
    detection_type: str | None = None,
    sample_alert_id: str | None = None,
) -> RuleSchema | None:
    """Derive a rule's schema from its own SPL (preferred) or its field names.

    The SPL is authoritative: it states every column the search returns, while an
    individual notable only carries the fields this one event populated. When the
    search cannot be analysed (``inputlookup``/``join``/raw base search), the
    alert's own fields are the best available answer and are marked as such.

    Returns ``None`` when there is nothing to learn from — an alert with neither
    a usable search nor any field.
    """
    fields_map: Mapping[str, Any] = alert_fields or {}
    analysis = analyse_search(spl) if spl else SearchAnalysis()
    derived_from = "spl"

    if analysis.fields:
        # Union in the fields the alert actually carried: a parser gap must not
        # drop a column the event proves exists.
        fields = dedupe(list(analysis.fields) + list(fields_map))
        # The *key* comes from the rule's declaration alone. Letting an extra
        # payload field in would make one alert's shape change the dedup key of
        # every other alert of the same rule (a test that injects `src_domain`
        # into a whole corpus must not reshuffle its campaigns).
        key_fields = list(analysis.fields)
        # Columns projected *before* a construct we cannot analyse (a join's
        # right side, ``stats values(*) as *``) are still real columns; only the
        # completeness of the list is in doubt. Keep them and let the flag say so.
        output_fields_known = analysis.known
        derived_from = "spl"
    elif fields_map:
        fields = list(fields_map)
        key_fields = fields
        derived_from = "alert_fields"
        output_fields_known = False
    else:
        return None

    if not fields:
        return None

    kinds: dict[str, str] = {}
    for column in fields:
        kind = field_kind(column, analysis.data_models, fields_map.get(column))
        if kind is not None:
            kinds[column] = kind

    shape = classify_shape(fields, kinds, analysis.data_models)
    by_kind: dict[str, list[str]] = {}
    for column, kind in kinds.items():
        by_kind.setdefault(kind, []).append(column)

    # A *key* column must be justified by its name. `field_kind` falls back to
    # the value when the name says nothing, which is right for mining evidence
    # but wrong for identity: a DNS notable's `Description` carries a blog URL,
    # and keying on it made every observation unique and 500 characters long.
    # Offline derivation never sees values, so this also keeps runtime and
    # catalog keys identical.
    name_kinds = {
        column: kind for column in key_fields if (kind := field_kind(column, analysis.data_models)) is not None
    }

    del security_domain, detection_type  # provenance columns live on the row, not here
    return RuleSchema(
        rule_name=rule_name,
        output_fields=tuple(fields),
        field_kinds=kinds,
        observation_shape=shape,
        observation_key_columns=tuple(observation_key_columns(key_fields, name_kinds or kinds, shape)),
        key_columns_by_kind={kind: tuple(cols) for kind, cols in by_kind.items()},
        data_models=tuple(dedupe(analysis.data_models)),
        output_fields_known=output_fields_known,
        derived_from=derived_from,
        source="runtime",
        sample_alert_id=sample_alert_id,
    )


__all__ = [
    "ENTITY_KINDS",
    "FIELD_KINDS",
    "GENERIC_PRIORITY",
    "KINDS",
    "THREAT_OBJECT_TYPE_KINDS",
    "MAX_KEY_COLUMNS",
    "SCHEMA_VERSION",
    "SHAPE_KEY_COLUMNS",
    "RuleSchema",
    "SearchAnalysis",
    "analyse_search",
    "classify_shape",
    "dedupe",
    "derive_schema",
    "field_kind",
    "is_network_datamodel",
    "kind_from_threat_object_type",
    "kind_from_value",
    "leaf",
    "observation_key_columns",
    "split_pipeline",
]
