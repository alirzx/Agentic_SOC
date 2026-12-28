"""The correlation engine: claim → observe → score → case (doc §7).

Cycle outline
-------------
1. **Claim** a batch of alerts atomically (``correlation_owner`` lock). Losing
   the race means another engine owns the alert; we walk away and retry later.
2. **Load context** — every uncased alert in the lookback window, not just the
   claimed ones. Grouping needs the neighbourhood; only *case creation* is
   limited to what we just claimed.
3. **Extract twice.** Weights depend on tenant frequency, and frequency depends
   on extraction, so cycle 1 extracts to measure and cycle 2 extracts with the
   measurement. Both passes are pure functions over in-memory dicts.
4. **Observe & score.** Alerts collapse into observations (graph-based dedup),
   observations are scored pairwise (L1/L2/L3), and θ-gated pairs form
   connected components.
5. **Create.** Each component is canonicalised (soft-dedup losers map to their
   winner), then handed to the API. The engine never writes case rows itself.

An alert with ``time_quality='alert_time_fallback'`` cannot seed a case and
contributes no L2/L3 (doc §3.3) — it may still be *linked* as evidence to a
case seeded by an alert with a real event time.

Exception (configurable): web/network-style rule names may seed a case on
alert-time alone when ``AISOC_CORRELATION_ALLOW_ALERT_TIME_SEED_WEB`` is on
(default off). Context L2/L3 points are still forfeited for fallback members.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
import re
import uuid
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import structlog

from app._vendor.correlation_core import is_ambient_account
from app.core.config import settings
from app.normalizer.extract_keys import ExtractedKeys, extract_keys
from app.normalizer.roles import assign_role
from app.safe_db import (
    safe_execute,
    safe_executemany,
    safe_fetch,
    safe_transaction,
    tenant_db_scope,
)
from app.services.active_case_candidates import (
    AttachTier,
    classify_attach,
    find_active_case_candidates,
)
from app.services.asset_resolver import AssetResolver, NoopAssetResolver
from app.services.candidates import CandidateSet, validate_neo4j_paths
from app.services.case_client import CaseClient, CaseClientError
from app.services.case_dedup_witnesses import attach_case_witnesses
from app.services.case_entity_projection import rebuild_case_entity_projection
from app.services.decision_log import record_correlation_decision
from app.services.diagnostics import build_ambient_report, remember
from app.services.frequency import common_values, count_keys, store_frequency
from app.services.graph import GraphProjector
from app.services.observations import Observation, build_observation, group_observations
from app.services.rebuild_phases import run_rebuild_phase_cycle
from app.services.reassessment_queue import (
    claim_reassessments,
    complete_reassessment,
    defer_reassessment,
    load_reassessment_pair,
    schedule_reassessments,
    schedule_version_reassessments,
)
from app.services.rule_registry import (
    audit_rule_resolution,
    load_rule_identity_maps,
    resolve_rule_identity_map,
)
from app.services.rule_schema_resolver import get_rule_schema_resolver
from app.services.scoring import (
    Component,
    PairScore,
    TenantGraph,
    connected_components,
    score_matrix,
    score_pair,
)

logger = structlog.get_logger()

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

#: How many distinct rules the case summary names before it rolls the rest up
#: into "+N more". The full list lives in the Observations tab; the summary is
#: read in a case header, not in a report appendix.
_MAX_SUMMARY_RULES = 8
_MAX_CLEANUP_DETACHED_IDS = 50


def deferred_retry_seconds(retry_count: int) -> int:
    """Bounded exponential backoff for recoverable deferred decisions."""
    base = max(60, int(getattr(settings, "retry_base_seconds", 60)))
    maximum = max(base, int(getattr(settings, "retry_max_seconds", 3600)))
    count = max(0, int(retry_count))
    return min(maximum, base * (2 ** min(count, 10)))


def evidence_fingerprint(
    tenant_id: str | uuid.UUID,
    alert_ids: Sequence[str | uuid.UUID],
    reason: str,
) -> str:
    """Stable fingerprint of the evidence used for a terminal/deferred decision."""
    evidence = {
        "tenant_id": str(tenant_id),
        "reason": reason,
        "alert_ids": sorted(str(alert_id) for alert_id in alert_ids),
    }
    return hashlib.sha256(
        json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _cleanup_audit_entry_hash(
    *,
    prev_hash: str | None,
    row_id: uuid.UUID,
    tenant_id: uuid.UUID,
    action: str,
    resource: str,
    resource_id: str,
    changes: dict[str, Any],
    metadata: dict[str, Any],
    created_at: datetime,
) -> str:
    body = {
        "id": str(row_id),
        "tenant_id": str(tenant_id),
        "actor_id": None,
        "actor_email": None,
        "actor_ip": None,
        "action": action,
        "resource": resource,
        "resource_id": resource_id,
        "changes": changes,
        "metadata": metadata,
        "created_at": created_at.isoformat(),
    }
    serialised = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    digest = hashlib.sha256()
    digest.update((prev_hash or "").encode("utf-8"))
    digest.update(b"\x1faudit-log-v1\x1f")
    digest.update(serialised.encode("utf-8"))
    return digest.hexdigest()


def _short_window(first: datetime | None, last: datetime | None) -> str:
    """A one-line time window (``2026-11-12 14:48 → 14:52``)."""
    if first is None:
        return "time window unknown"
    if last is None or last == first:
        return f"first seen {first.strftime('%Y-%m-%d %H:%M')}"
    if first.date() == last.date():
        return f"{first.strftime('%Y-%m-%d %H:%M')} → {last.strftime('%H:%M')}"
    return f"{first.strftime('%Y-%m-%d %H:%M')} → {last.strftime('%Y-%m-%d %H:%M')}"

def _hostless_ip_evidence(
    members: Sequence[Observation],
    evidence_alert_count: int,
    min_evidence_alerts: int,
) -> bool:
    """Return whether validated IP keys justify relaxing the generic alert floor."""
    if evidence_alert_count < min_evidence_alerts:
        return False
    if any(member.hosts for member in members):
        return False

    ip_keys = [
        key
        for member in members
        for key in member.keys
        if key.kind == "ip" and key.weight > 0
    ]
    return bool(ip_keys)
#: Rule-name patterns that are event-backed even when Splunk only stamps
#: notable ``_time`` (no ``firstTime``). Used solely for the case-seed gate.
_WEB_NETWORK_SEED_RE = re.compile(
    r"(?:"
    r"web[_ \-]?attack|webshell|sql.?injection|path.?traversal|"
    r"cross[\-_ ]?site|xss|command.?injection|spring4shell|"
    r"owasp|waf|http.?scan|network.?scan|web.?app|"
    r"remote.?code.?execution|rce|directory.?traversal|"
    r"file.?upload|lfi|rfi|ssrf|xxe"
    r")",
    re.IGNORECASE,
)

_WEB_NETWORK_ROLE_PREFIXES = (
    "command_and_control",
    "exfiltration",
    "supply_chain",
    "initial_access",
)


def members_allow_alert_time_seed(members: Sequence[Observation]) -> bool:
    """True when the component is a web/network-style detection cluster."""
    for obs in members:
        for name in obs.rule_names:
            if name and _WEB_NETWORK_SEED_RE.search(name):
                return True
        role = (obs.role or "").strip().lower()
        if any(role.startswith(prefix) for prefix in _WEB_NETWORK_ROLE_PREFIXES):
            return True
    return False


def case_skip_reason(
    *,
    canonical: Sequence[str],
    claimed: Sequence[str],
    members: Sequence[Observation],
    min_alerts: int,
    evidence_alert_count: int = 0,
    hostless_ip_min_evidence_alerts: int = 2,
    allow_web_network_alert_time: bool | None = None,
) -> str | None:
    """Why this component must not open a case (``None`` when it may).

    A case asserts that several *distinct* alerts agree with each other, so the
    floor is counted on the canonical alerts the case would list — not on the
    component's raw alerts, where one detection repeated on twenty hosts looks
    like a campaign, and not on the claimable subset, which ownership may have
    already given to a stronger cluster. Refusing here is what keeps
    "campaign" cases from being opened around a single alert.
    """
    if not claimed:
        # Strong cluster, but every canonical alert already belongs to a case
        # (legacy promoter or an earlier cycle). Reporting this as
        # "below_min" would hide the real reason in ops.
        return "already_owned"
    if len(canonical) < min_alerts:
        if not _hostless_ip_evidence(
            members,
            evidence_alert_count,
            hostless_ip_min_evidence_alerts,
        ):
            return "below_min_case_alerts"
    # A case must be seeded by at least one observation with a real event time
    # (doc §3.3), unless the cluster is a web/network wave and the operator
    # opted into alert-time seeding for those families.
    if not any(o.time_quality_ok for o in members):
        allow = (
            settings.allow_alert_time_seed_for_web_network
            if allow_web_network_alert_time is None
            else allow_web_network_alert_time
        )
        if allow and members_allow_alert_time_seed(members):
            return None
        return "alert_time_fallback"
    return None


#: Role family → case theme vocabulary (kept aligned with the legacy promoter's
#: themes so the console shows one consistent set of campaign names).
_ROLE_THEME: dict[str, str] = {
    "credential_access": "credential-access",
    "lateral_movement": "lateral-movement",
    "supply_chain": "initial-access",
    "command_and_control": "command-and-control",
    "exfiltration": "exfiltration",
    "privilege_escalation": "privilege-escalation",
    "execution": "execution",
    "persistence": "persistence",
    "defense_evasion": "defense-evasion",
    "discovery": "discovery",
    "collection": "collection",
    "impact": "impact",
}

_THEME_TITLE: dict[str, str] = {
    "attack-chain": "Suspected comprehensive attack-chain campaign",
    "credential-access": "Suspected credential-access campaign",
    "lateral-movement": "Suspected lateral-movement campaign",
    "initial-access": "Suspected initial-access campaign",
    "command-and-control": "Suspected C2 / command-and-control campaign",
    "exfiltration": "Suspected data-exfiltration campaign",
    "privilege-escalation": "Suspected privilege-escalation campaign",
    "execution": "Suspected malware-execution campaign",
    "persistence": "Suspected persistence campaign",
    "impact": "Suspected impact / ransomware campaign",
    "discovery": "Suspected discovery campaign",
    "collection": "Suspected collection campaign",
    "unclassified": "Correlated security activity",
}


_RULE_THEME_NEEDLES: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "credential-access",
        (
            "failed to authenticate",
            "failed logon",
            "failed login",
            "brute force",
            "password spray",
            "bad user account",
            "misspelled or bad user",
            "account lockout",
        ),
    ),
    (
        "execution",
        (
            "malicious file",
            "malware",
            "powershell",
            "webshell",
            "web shell",
            "execution policy",
            "encoded command",
        ),
    ),
    (
        "lateral-movement",
        ("lateral", "psexec", "wmi remote", "remote service", "pass the hash"),
    ),
    (
        "command-and-control",
        ("command and control", "c2 ", "beacon", "callback"),
    ),
    (
        "initial-access",
        ("phishing", "exploit", "initial access", "drive-by"),
    ),
    (
        "discovery",
        ("discovery", "account enumeration", "network scan", "port scan"),
    ),
    (
        "privilege-escalation",
        ("privilege escalation", "uac bypass", "potato"),
    ),
)

_HASH_VALUE = re.compile(r"^[a-fA-F0-9]{32,64}$")
_GUID_VALUE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def _rule_blob(observations: Sequence[Observation]) -> str:
    names: list[str] = []
    for observation in observations:
        names.extend(str(name) for name in (observation.rule_names or []) if name)
        if observation.key:
            names.append(str(observation.key))
    return " ".join(names).lower()


def theme_from_rule_names(observations: Sequence[Observation]) -> str | None:
    blob = _rule_blob(observations)
    if not blob.strip():
        return None
    for theme, needles in _RULE_THEME_NEEDLES:
        if any(needle in blob for needle in needles):
            return theme
    return None


def derive_case_theme(
    observations: Sequence[Observation],
    attack_chain_hint: Mapping[str, str] | None,
) -> str:
    if attack_chain_hint and attack_chain_hint.get("theme") == "attack-chain":
        return "attack-chain"

    role_counts = Counter(_role_family(observation.role) for observation in observations)
    if not role_counts:
        return theme_from_rule_names(observations) or "unclassified"
    ranked = role_counts.most_common(2)
    top_role, top_count = ranked[0]
    if top_role in {"aggregation", "general", "general-intrusion", "unknown", "unclassified"}:
        return theme_from_rule_names(observations) or "unclassified"
    if len(ranked) > 1 and ranked[1][1] == top_count:
        return theme_from_rule_names(observations) or "unclassified"
    return _ROLE_THEME.get(top_role, "unclassified")


def _is_username_dump(value: str) -> bool:
    tokens = [part for part in value.split() if part]
    return len(tokens) >= 3 or len(value) > 48


def _short_indicator(value: str) -> str:
    text = value.strip()
    if _HASH_VALUE.match(text):
        return f"{text[:12]}…"
    guid = text.split("|", 1)[-1]
    if _GUID_VALUE.match(guid):
        return f"{guid[:8]}…"
    return text


def _short_rule_name(name: str) -> str:
    text = str(name or "").strip()
    text = re.sub(r"^ESCU\s*-\s*", "", text, flags=re.IGNORECASE)
    text = re.sub(r"\s*-\s*Rule$", "", text, flags=re.IGNORECASE)
    text = re.sub(r"^Soorin-Endpoint-", "", text, flags=re.IGNORECASE)
    text = re.sub(r"^Endpoint\s*-\s*Soorin\s*-\s*", "", text, flags=re.IGNORECASE)
    return text[:90].strip(" -")


def _dominant_rule_names(members: Sequence[Observation]) -> list[str]:
    counts: Counter[str] = Counter()
    for observation in members:
        for rule in observation.rule_names or []:
            cleaned = str(rule).strip()
            if cleaned:
                counts[cleaned] += 1
    return [name for name, _count in counts.most_common(2)]


def _collapse_asset_aliases(values: Sequence[str]) -> list[str]:
    chosen: dict[str, str] = {}
    order: list[str] = []
    for value in values:
        key = value.strip().lower().split(".", 1)[0]
        if not key:
            continue
        previous = chosen.get(key)
        if previous is None:
            chosen[key] = value
            order.append(key)
            continue
        if "." in value and "." not in previous:
            chosen[key] = value
    return [chosen[key] for key in order]


def _rank_title_entities(members: Sequence[Observation]) -> tuple[str, ...]:
    priority = {"host": 0, "domain": 1, "ip": 2, "user": 3, "hash": 4, "process_guid": 5}
    support: Counter[str] = Counter()
    weights: dict[str, int] = {}
    for observation in members:
        for key in observation.keys:
            kind = str(key.kind).strip().lower()
            if kind not in priority or key.weight < 2:
                continue
            kind_value = str(key.value).strip()
            if kind == "user" and (is_ambient_account(kind_value) or _is_username_dump(kind_value)):
                continue
            support[key.token] += 1
            weights[key.token] = max(weights.get(key.token, 0), key.weight)
    ranked = tuple(
        sorted(
            support,
            key=lambda token: (
                -support[token],
                -weights.get(token, 0),
                priority.get(token.split(":", 1)[0], 9),
                token,
            ),
        )
    )
    if any(token.startswith(("host:", "domain:", "ip:")) for token in ranked):
        return ranked
    hosts: list[str] = []
    for observation in members:
        for host in observation.hosts:
            token = f"host:{str(host).strip()}"
            if host and token not in hosts:
                hosts.append(token)
    return tuple(hosts[:2]) + ranked


def build_case_title(
    theme: str,
    ranked_entities: Sequence[str],
    rule_names: Sequence[str] | None = None,
) -> str:
    base = _THEME_TITLE.get(theme, "Correlated security activity")
    assets: list[str] = []
    users: list[str] = []
    processes: list[str] = []

    for ranked in ranked_entities:
        kind, separator, value = ranked.partition(":")
        kind = kind.strip().lower()
        value = value.strip() if separator else ranked.strip()
        if not value:
            continue
        if is_ambient_account(value) or _is_username_dump(value):
            continue
        if kind == "user":
            users.append(value)
        elif kind in {"host", "domain", "ip"}:
            assets.append(value.split("|", 1)[-1])
        elif kind in {"process_guid", "hash", "process", "file"}:
            processes.append(_short_indicator(value.split("|", 1)[-1]))
        elif not separator:
            lowered = value.lower()
            if "." in lowered or lowered.startswith(("host-", "srv", "server", "win", "dc")):
                assets.append(value)
            else:
                users.append(value)

    entities: list[str] = []
    seen: set[str] = set()
    for value in _collapse_asset_aliases(assets):
        if value not in seen:
            seen.add(value)
            entities.append(value)
    if len(entities) < 3:
        for value in users:
            if value not in seen:
                seen.add(value)
                entities.append(value)
                break
    if len(entities) < 2:
        for value in processes:
            if value not in seen:
                seen.add(value)
                entities.append(value)
    entities = entities[:3]
    rules = [_short_rule_name(name) for name in (rule_names or []) if _short_rule_name(name)]
    if rules:
        lead = rules[0] if theme == "unclassified" else f"{base}: {rules[0]}"
    else:
        lead = base
    if not entities:
        return lead[:500]
    return f"{lead} on {', '.join(entities)}"[:500]


@dataclass(frozen=True)
class LaneOutcome:
    attached_alert_ids: frozenset[str] = frozenset()
    blocked_alert_ids: frozenset[str] = frozenset()
    candidate_alert_ids: frozenset[str] = frozenset()


def exclude_blocked_alerts(alert_ids: Sequence[str], blocked_alert_ids: frozenset[str]) -> list[str]:
    blocked = set(blocked_alert_ids)
    return [str(alert_id) for alert_id in alert_ids if str(alert_id) not in blocked]


@dataclass
class CycleResult:
    tenant_id: str
    claimed: int = 0
    context: int = 0
    observations: int = 0
    components: int = 0
    cases_created: int = 0
    cases_reused: int = 0
    alerts_linked: int = 0
    alerts_deduplicated: int = 0
    skipped_no_case: int = 0
    errors: int = 0
    candidate_mode: str = "off"
    candidate_pairs_local: int = 0
    candidate_pairs_neo4j: int = 0
    neo4j_paths_accepted: int = 0
    neo4j_paths_rejected: int = 0
    neo4j_candidate_truncated: bool = False
    neo4j_candidate_fallback: bool = False
    hidden_losers_reconciled: int = 0
    invalid_cases_deleted: int = 0
    coverage_alerts_repaired: int = 0
    stale_claims_released: int = 0
    skip_counts: dict[str, int] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    #: Ambient-key decisions for this cycle (see ``services/diagnostics.py``):
    #: which values were wallpaper and which pairs were refused for sharing
    #: nothing but them. Also cached per tenant for ``GET /v1/diagnostics``.
    diagnostics: dict[str, Any] | None = None

    def as_dict(self, *, include_full_diagnostics: bool = False) -> dict[str, Any]:
        """Convert to dict for logging or serialization.

        By default, diagnostics are summarized (counts only) to keep logs compact.
        Set include_full_diagnostics=True to include lists of ambient_keys and vetoed_pairs.
        """
        result = {
            "tenant_id": self.tenant_id,
            "claimed": self.claimed,
            "context": self.context,
            "observations": self.observations,
            "components": self.components,
            "cases_created": self.cases_created,
            "cases_reused": self.cases_reused,
            "alerts_linked": self.alerts_linked,
            "alerts_deduplicated": self.alerts_deduplicated,
            "skipped_no_case": self.skipped_no_case,
            "errors": self.errors,
            "candidate_mode": self.candidate_mode,
            "candidate_pairs_local": self.candidate_pairs_local,
            "candidate_pairs_neo4j": self.candidate_pairs_neo4j,
            "neo4j_paths_accepted": self.neo4j_paths_accepted,
            "neo4j_paths_rejected": self.neo4j_paths_rejected,
            "neo4j_candidate_truncated": self.neo4j_candidate_truncated,
            "neo4j_candidate_fallback": self.neo4j_candidate_fallback,
            "hidden_losers_reconciled": self.hidden_losers_reconciled,
            "invalid_cases_deleted": self.invalid_cases_deleted,
            "coverage_alerts_repaired": self.coverage_alerts_repaired,
            "stale_claims_released": self.stale_claims_released,
            "skip_counts": self.skip_counts,
            "notes": self.notes,
        }

        # Log diagnostics summary only (not full lists)
        if self.diagnostics:
            if include_full_diagnostics:
                result["diagnostics"] = self.diagnostics
            else:
                # Compact summary for logs
                result["diagnostics_summary"] = {
                    "ambient_key_count": len(self.diagnostics.get("ambient_keys", [])),
                    "vetoed_pair_count": self.diagnostics.get("vetoed_pair_count", 0),
                    "vetoed_pairs_truncated": self.diagnostics.get("vetoed_pairs_truncated", False),
                }
        return result


def as_payload(value: Any) -> dict[str, Any]:
    """Decode a ``llm_payload`` column into a dict.

    asyncpg returns JSONB as ``str`` unless a type codec is registered on the
    pool, and the same row can arrive as a dict in tests. Normalising here keeps
    every downstream call site free of the distinction.
    """
    if isinstance(value, Mapping):
        return dict(value)
    if isinstance(value, (str, bytes, bytearray)):
        try:
            decoded = json.loads(value)
        except (TypeError, ValueError):
            return {}
        return dict(decoded) if isinstance(decoded, Mapping) else {}
    return {}


def _tag_values(tags: Any) -> list[str]:
    """Normalise ``alerts.tags`` which may be a JSON array or an object."""
    if isinstance(tags, str):
        try:
            tags = json.loads(tags)
        except (TypeError, ValueError):
            return []
    if isinstance(tags, list):
        return [str(t) for t in tags]
    if isinstance(tags, Mapping):
        out: list[str] = []
        for key, value in tags.items():
            out.append(str(key))
            if isinstance(value, str):
                out.append(value)
        return out
    return []


def _dedup_target(tags: Any) -> str | None:
    for value in _tag_values(tags):
        if value.startswith("deduplicated_into:"):
            candidate = value.split(":", 1)[1].strip()
            try:
                return str(uuid.UUID(candidate))
            except (ValueError, TypeError):
                return None
    return None


def build_attack_chain_hint(
    *,
    member_count: int,
    reliable_count: int,
    lineage_pair_count: int,
    event_span_seconds: float,
    rule_count: int,
    technique_count: int,
    role_family_count: int = 0,
    enforce_rule_technique_minima: bool = False,
) -> dict[str, str] | None:
    """Canonical attack-chain evidence gate shared by engine and preview paths."""
    if not getattr(settings, "attack_chain_campaign_enabled", True):
        return None
    member_count = int(member_count)
    reliable_count = int(reliable_count)
    lineage_pair_count = int(lineage_pair_count)
    event_span_seconds = float(event_span_seconds or 0)
    rule_count = int(rule_count)
    technique_count = int(technique_count)
    role_family_count = int(role_family_count)

    if member_count < 2 or reliable_count < 2:
        return None
    if lineage_pair_count < 1:
        return None
    if event_span_seconds < getattr(settings, "attack_chain_min_event_span_seconds", 1800):
        return None
    if enforce_rule_technique_minima:
        if rule_count < getattr(settings, "attack_chain_min_rules", 6):
            return None
        if technique_count < getattr(settings, "attack_chain_min_techniques", 4):
            return None
    return {
        "theme": "attack-chain",
        "rule_count": str(rule_count),
        "technique_count": str(technique_count),
        "role_family_count": str(role_family_count),
        "event_span_seconds": str(int(event_span_seconds)),
    }


def detect_attack_chain_campaign(
    component: Component,
    observations: Sequence[Observation],
) -> dict[str, str] | None:
    """Annotate a scored component that already has bounded lineage evidence."""
    member_keys = set(component.observation_keys)
    members = [observation for observation in observations if observation.key in member_keys]
    reliable = [observation for observation in members if observation.time_quality_ok]

    internal_pairs = [
        pair
        for pair in component.pairs
        if pair.veto is None
        and pair.total >= settings.theta
        and pair.l1 >= 2
        and (pair.l2 > 0 or pair.l3 > 0)
    ]

    event_values = [
        value
        for observation in reliable
        for value in (observation.first_seen, observation.last_seen)
        if value is not None
    ]
    event_span = (
        (max(event_values) - min(event_values)).total_seconds()
        if len(event_values) >= 2
        else 0
    )

    rule_names = {
        str(rule).strip()
        for observation in members
        for rule in observation.rule_names
        if str(rule).strip()
    }
    techniques = {
        str(technique).strip()
        for observation in members
        for technique in observation.techniques
        if str(technique).strip()
    }
    role_families = {
        str(observation.role_family).strip()
        for observation in members
        if str(observation.role_family).strip()
    }
    return build_attack_chain_hint(
        member_count=len(members),
        reliable_count=len(reliable),
        lineage_pair_count=len(internal_pairs),
        event_span_seconds=event_span,
        rule_count=len(rule_names),
        technique_count=len(techniques),
        role_family_count=len(role_families),
    )


def _role_family(role: str) -> str:
    return role.split(":", 1)[0] if role else "general"


class CorrelationEngine:
    def __init__(
        self,
        pool: Any,
        *,
        graph: GraphProjector | None = None,
        case_client: CaseClient | None = None,
        asset_resolver: AssetResolver | None = None,
    ) -> None:
        self._pool = pool
        self._graph = graph
        self._client = case_client
        self._asset_resolver = asset_resolver or NoopAssetResolver()
        self._owns_client = case_client is None

    # ── database helpers ──────────────────────────────────────────────────
    async def _reconcile_stale_claims(self, tenant_id: uuid.UUID) -> int:
        """Release graph-engine claims that were never consumed within the TTL."""
        rows = await safe_fetch(
            self._pool,
            """
            UPDATE alerts
               SET correlation_owner = NULL,
                   correlation_claimed_at = NULL,
                   correlation_state = CASE
                       WHEN coalesce(disposition, '') IN
                            ('false_positive', 'benign', 'benign_true_positive')
                       THEN 'no_case'
                       ELSE 'claimed'
                   END,
                   updated_at = now()
             WHERE tenant_id = $1
               AND correlation_owner = $2
               AND correlation_state = 'claimed'
               AND correlation_claimed_at IS NOT NULL
               AND correlation_claimed_at < now() - make_interval(mins => $3)
               AND case_id IS NULL
               AND funnel_stage IS DISTINCT FROM 'deduplicated'
               AND canonical_alert_id IS NULL
            RETURNING id
            """,
            tenant_id,
            settings.owner,
            settings.claim_ttl_minutes,
            operation_name="reconcile_stale_claims",
        )
        return len(rows)

    async def _retry_columns_ready(self, tenant_id: uuid.UUID) -> bool:
        rows = await safe_fetch(
            self._pool,
            """
            SELECT
              EXISTS (
                SELECT 1 FROM information_schema.columns
                WHERE table_schema = 'public'
                  AND table_name = 'alerts'
                  AND column_name = 'correlation_retry_at'
              ) AS retry_at,
              EXISTS (
                SELECT 1 FROM information_schema.columns
                WHERE table_schema = 'public'
                  AND table_name = 'alerts'
                  AND column_name = 'correlation_evidence_fingerprint'
              ) AS fingerprint,
              EXISTS (
                SELECT 1 FROM information_schema.columns
                WHERE table_schema = 'public'
                  AND table_name = 'correlation_observations'
                  AND column_name = 'search_windows'
              ) AS search_windows
            """,
            operation_name="check_retry_schema",
        )
        if not rows:
            return False
        return bool(rows[0].get("retry_at") and rows[0].get("fingerprint") and rows[0].get("search_windows"))

    async def _claim(self, tenant_id: uuid.UUID, limit: int) -> list[uuid.UUID]:
        """Atomically take ownership of unclaimed alerts (doc §7.1).

        ``FOR UPDATE SKIP LOCKED`` plus the ``correlation_owner IS NULL``
        predicate means exactly one engine wins each row, even when the legacy
        promoter is running concurrently.

        The claim TTL exists for one purpose: to retry a cycle that died while
        it owned a row. It must never resurrect *consumed* evidence. Soft-dedup
        losers (``funnel_stage='deduplicated'``) carry no ``case_id`` of their
        own, so before this guard existed the TTL re-claimed them, overwrote
        their terminal ``correlation_state`` with ``claimed``, and the candidate
        queue then offered the campaign that had already been cased as a brand
        new one (all-in-one run: 61 alerts, score 6, next to the case they had
        produced). Terminal states are excluded for the same reason; only an
        in-flight claim past its TTL may be retried.
        """
        retry_ready = await self._retry_columns_ready(tenant_id)
        query = """
            WITH candidates AS (
                SELECT id
                  FROM alerts
                 WHERE tenant_id = $1
                   AND llm_payload IS NOT NULL
                   AND case_id IS NULL
                   AND COALESCE(disposition, '') NOT IN
                       ('false_positive', 'benign', 'benign_true_positive')
                   AND (
                         NULLIF(BTRIM(COALESCE(disposition, '')), '') IS NOT NULL
                      OR created_at <= now() - make_interval(secs => $6)
                   )
                   AND funnel_stage IS DISTINCT FROM 'deduplicated'
                   AND canonical_alert_id IS NULL
                   AND COALESCE(correlation_state, '') IS DISTINCT FROM 'cased'
                   AND correlation_state IS DISTINCT FROM 'no_case'
                   AND (
                         correlation_state IS DISTINCT FROM 'deferred'
                      OR (
                         correlation_state = 'deferred'
                         AND (correlation_retry_at IS NULL
                              OR correlation_retry_at <= now())
                      )
                   )
                   AND (
                         correlation_owner IS NULL
                      OR (correlation_owner = $2
                          AND correlation_state = 'error')
                      OR (correlation_owner = $2
                          AND correlation_claimed_at < now() - make_interval(mins => $4))
                   )
                 ORDER BY created_at ASC
                 LIMIT $3
                 FOR UPDATE SKIP LOCKED
            )
            UPDATE alerts a
               SET correlation_owner = $2,
                   correlation_claimed_at = now(),
                   correlation_state = 'claimed',
                   normalizer_version = $5,
                   updated_at = now()
              FROM candidates c
             WHERE a.id = c.id
            RETURNING a.id
            """
        if retry_ready:
            pass
        else:
            query = query.replace(
                """                   AND correlation_state IS DISTINCT FROM 'no_case'
                   AND (
                         correlation_state IS DISTINCT FROM 'deferred'
                      OR (
                         correlation_state = 'deferred'
                         AND (correlation_retry_at IS NULL
                              OR correlation_retry_at <= now())
                      )
                   )
""",
                """                   AND (
                         correlation_state IS DISTINCT FROM 'no_case'
                      OR (
                         correlation_state = 'no_case'
                         AND correlation_owner IS NULL
                         AND correlation_evidence_version IS NOT NULL
                         AND correlation_evidence_version IS DISTINCT FROM $5
                      )
                   )
""",
            )
        rows = await safe_fetch(
            self._pool,
            query,
            tenant_id,
            settings.owner,
            limit,
            settings.claim_ttl_minutes,
            settings.normalizer_version,
            settings.triage_grace_seconds,
            operation_name="claim_alerts",
        )
        return [row["id"] for row in rows]

    async def _load_context(self, tenant_id: uuid.UUID) -> list[Mapping[str, Any]]:
        retry_ready = await self._retry_columns_ready(tenant_id)
        query = """
            SELECT id, title, severity, rule_name, funnel_stage, case_id,
                   created_at, tags, llm_payload
              FROM alerts
             WHERE tenant_id = $1
               AND llm_payload IS NOT NULL
               AND case_id IS NULL
               AND (
                            funnel_stage = 'deduplicated'
                        OR canonical_alert_id IS NOT NULL
                        OR (
                              correlation_state IS DISTINCT FROM 'no_case'
                              AND (
                                     correlation_state IS DISTINCT FROM 'deferred'
                                 OR (
                                        correlation_state = 'deferred'
                                        AND (correlation_retry_at IS NULL
                                              OR correlation_retry_at <= now())
                                 )
                              )
                  )
               )
               AND COALESCE(disposition, '') NOT IN
                   ('false_positive', 'benign', 'benign_true_positive')
               AND (
                     NULLIF(BTRIM(COALESCE(disposition, '')), '') IS NOT NULL
                  OR created_at <= now() - make_interval(secs => $4)
               )
               AND created_at >= now() - make_interval(hours => $2)
             ORDER BY created_at ASC
             LIMIT $3
            """
        if not retry_ready:
            query = query.replace(
                     """               AND (
                            funnel_stage = 'deduplicated'
                        OR canonical_alert_id IS NOT NULL
                        OR (
                              correlation_state IS DISTINCT FROM 'no_case'
                              AND (
                                     correlation_state IS DISTINCT FROM 'deferred'
                                 OR (
                                        correlation_state = 'deferred'
                                        AND (correlation_retry_at IS NULL
                                              OR correlation_retry_at <= now())
                                 )
                              )
                        )
                    )
""",
                """               AND (
                            funnel_stage = 'deduplicated'
                        OR canonical_alert_id IS NOT NULL
                        OR (
                              correlation_state IS DISTINCT FROM 'no_case'
                              OR (
                                     correlation_state = 'no_case'
                                     AND correlation_owner IS NULL
                                     AND correlation_evidence_version IS NOT NULL
                                     AND correlation_evidence_version IS DISTINCT FROM $4
                              )
                        )
                    )
""",
            )
            fallback_query = query.replace(
                "make_interval(secs => $4)",
                "make_interval(secs => $5)",
            )
            query = fallback_query
            args = (
                tenant_id,
                settings.lookback_hours,
                settings.max_alerts_per_cycle,
                settings.normalizer_version,
                settings.triage_grace_seconds,
            )
        else:
            args = (
                tenant_id,
                settings.lookback_hours,
                settings.max_alerts_per_cycle,
                settings.triage_grace_seconds,
            )
        rows = await safe_fetch(
            self._pool,
            query,
            *args,
            operation_name="load_context",
        )
        return rows

    async def _load_role_overrides(self, tenant_id: uuid.UUID) -> dict[str, str]:
        rows = await safe_fetch(
            self._pool,
            "SELECT rule_name, role FROM correlation_rule_roles WHERE tenant_id = $1",
            tenant_id,
            operation_name="load_role_overrides",
        )
        return {row["rule_name"]: row["role"] for row in rows}

    async def _load_mitre_role_maps(self) -> tuple[dict[str, tuple[str, ...]], dict[str, str]]:
        """Load catalog-backed technique and tactic role maps once per cycle."""
        rows = await safe_fetch(
            self._pool,
            """
            SELECT mt.technique_id,
                   mt.tactic_id,
                   mt.tactic_shortname,
                   COALESCE(mapping.role_family, '') AS role_family,
                   COALESCE(mapping.role_detail, '') AS role_detail
              FROM (
                    SELECT DISTINCT technique_id, tactic_id, tactic_shortname
                      FROM mitre_technique_tactics
                     WHERE catalog_version = (
                           SELECT catalog_version
                             FROM mitre_catalog_versions
                            WHERE is_active = TRUE
                            ORDER BY release_date DESC NULLS LAST, catalog_version DESC
                            LIMIT 1
                       )
                       AND technique_id IS NOT NULL
                       AND tactic_id IS NOT NULL
                   ) mt
              LEFT JOIN mitre_tactic_role_mapping mapping
                ON mapping.tactic_id = mt.tactic_id
            """,
            operation_name="load_mitre_role_maps",
        )

        technique_roles: dict[str, set[str]] = {}
        tactic_roles: dict[str, str] = {}
        for row in rows:
            role_family = str(row["role_family"] or "").strip().lower()
            role_detail = str(row["role_detail"] or "").strip().lower()
            if role_family:
                role = f"{role_family}:{role_detail}" if role_detail else role_family
                technique_roles.setdefault(str(row["technique_id"]).upper(), set()).add(role)

                tactic_key = str(row["tactic_shortname"] or row["tactic_id"]).strip().lower()
                if tactic_key:
                    tactic_roles.setdefault(tactic_key, role)
                tactic_id = str(row["tactic_id"] or "").strip().upper()
                if tactic_id:
                    tactic_roles.setdefault(tactic_id, role)

        return (
            {technique: tuple(sorted(roles)) for technique, roles in technique_roles.items()},
            tactic_roles,
        )

    # ── extraction ────────────────────────────────────────────────────────
    async def _extract_all(
        self,
        tenant_id: uuid.UUID,
        rows: Sequence[Mapping[str, Any]],
        *,
        freq: Mapping[tuple[str, str], int] | None = None,
        common: Iterable[str] | None = None,
        audit: bool = False,
    ) -> dict[uuid.UUID, ExtractedKeys]:
        out: dict[uuid.UUID, ExtractedKeys] = {}
        resolution_cache: dict[str, Any] = {}
        # One registry read per cycle: resolving per rule name re-scanned the
        # whole map table once per distinct rule, which dominated the cycle.
        registry = await load_rule_identity_maps(self._pool, tenant_id)
        # What each rule declares it emits. Resolved once per distinct rule per
        # pass: the catalog table is consulted first, an unknown rule is derived
        # from its own `rule.spl` and written back, and the resolver's LRU/TTL
        # cache means the other two extraction passes in this cycle (and the
        # next cycle) cost nothing.
        schema_resolver = get_rule_schema_resolver(self._pool)
        schema_cache: dict[str, Any] = {}

        for row_index, row in enumerate(rows):
            payload = as_payload(row["llm_payload"])
            rule_name = str(payload.get("rule_name") or row.get("rule_name") or "").strip()
            if rule_name not in resolution_cache:
                resolution_cache[rule_name] = resolve_rule_identity_map(
                    tenant_id,
                    rule_name,
                    registry,
                )
            resolution = resolution_cache[rule_name]
            if rule_name not in schema_cache:
                schema_cache[rule_name] = await schema_resolver.resolve(
                    rule_name,
                    payload,
                    tenant_id=str(tenant_id),
                )
            schema = schema_cache[rule_name]

            identity_map = None
            identity_source = resolution.matched_source
            if resolution.map is not None:
                identity_map = {
                    "host_fields": resolution.map.host_fields,
                    "user_fields": resolution.map.user_fields,
                    "ip_fields": resolution.map.ip_fields,
                    "domain_fields": resolution.map.domain_fields,
                    "hash_fields": resolution.map.hash_fields,
                    "process_guid_fields": resolution.map.process_guid_fields,
                    "excluded_fields": resolution.map.excluded_fields,
                    "field_kind_overrides": resolution.map.field_kind_overrides,
                }
            elif schema is not None and schema.output_fields_known and schema.has_entities:
                # No operator mapping for this rule: mine exactly the columns its
                # own search declares. This replaces the retired global
                # `ESCU - *` wildcard, which applied five corpus slices' field
                # names to every ESCU rule and — because a map is a closed
                # taxonomy — silently dropped every column it did not list.
                identity_map = schema.identity_fields()
                identity_source = "catalog_fields"

            extracted = extract_keys(
                payload,
                settings.normalizer_version,
                freq=freq,
                common_values=common,
                identity_map=identity_map,
                identity_map_source=identity_source,
                rule_schema=schema.extraction_hint() if schema is not None else None,
            )
            out[row["id"]] = extracted

            if audit:
                filtered_values: dict[str, list[str]] = {}
                for item in extracted.filtered:
                    reason = str(item.get("reason") or "filtered")
                    value = str(item.get("value") or "")
                    if value:
                        filtered_values.setdefault(reason, []).append(value[:200])

                await audit_rule_resolution(
                    self._pool,
                    tenant_id=tenant_id,
                    alert_id=row["id"],
                    rule_name=rule_name,
                    resolution=resolution,
                    normalizer_version=settings.normalizer_version,
                    resolved_host_fields=resolution.map.host_fields if resolution.map else (),
                    resolved_user_fields=resolution.map.user_fields if resolution.map else (),
                    resolved_ip_fields=resolution.map.ip_fields if resolution.map else (),
                    missing_fields=extracted.missing_fields,
                    filtered_values=filtered_values,
                )
            if row_index % 100 == 99:
                await asyncio.sleep(0)
        return out

    def _observations(
        self,
        rows: Sequence[Mapping[str, Any]],
        extracted: Mapping[uuid.UUID, ExtractedKeys],
        overrides: Mapping[str, str],
        mitre_technique_roles: Mapping[str, tuple[str, ...]] | None = None,
        mitre_tactic_roles: Mapping[str, str] | None = None,
    ) -> list[Observation]:
        observations: list[Observation] = []
        for row in rows:
            keys = extracted[row["id"]]
            payload = as_payload(row["llm_payload"])
            alert_fields = payload.get("alert_fields") if isinstance(payload, Mapping) else None
            role = assign_role(
                rule_name=str(payload.get("rule_name") or row["rule_name"] or ""),
                alert_fields=alert_fields if isinstance(alert_fields, Mapping) else None,
                techniques=keys.techniques,
                rule_overrides=overrides,
                mitre_tactics=list(keys.tactics),
                mitre_technique_roles=mitre_technique_roles,
                mitre_tactic_roles=mitre_tactic_roles,
                catalog_role={
                    "role_family": keys.role_family,
                    "role_detail": keys.role_detail,
                    "c2_family": keys.c2_family,
                },
            )
            observations.append(
                build_observation(payload, keys, alert_id=str(row["id"]), role=role)
            )
        return observations

    # ── component → case payload ──────────────────────────────────────────
    def _canonicalise(
        self,
        component: Component,
        by_alert: Mapping[str, Mapping[str, Any]],
    ) -> tuple[list[str], list[str]]:
        """Return canonical winners and outcome-distinct dedup witnesses."""
        canonical: list[str] = []
        witnesses: list[str] = []
        for alert_id in component.alert_ids:
            row = by_alert.get(alert_id)
            if row is None:
                continue
            if str(row["funnel_stage"] or "") == "deduplicated":
                if alert_id not in witnesses:
                    witnesses.append(alert_id)
                continue
            if row.get("canonical_alert_id") is not None:
                if alert_id not in witnesses:
                    witnesses.append(alert_id)
                continue
            if alert_id not in canonical:
                canonical.append(alert_id)
        return canonical, witnesses

    def _campaign_identity(
        self,
        members: Sequence[Observation],
        alert_ids: Sequence[str],
        by_alert: Mapping[str, Mapping[str, Any]],
        *,
        attack_chain_hint: Mapping[str, str] | None = None,
    ) -> tuple[str, str, str]:
        """Return ``(theme, campaign_key, primary_entity_token)``."""
        theme = derive_case_theme(members, attack_chain_hint)

        # Primary entity: the value shared by the most observations, preferring
        # host > user > ip > domain at equal support.
        ranked_entities = _rank_title_entities(members)
        if ranked_entities:
            token = ranked_entities[0]
            kind, _, value = token.partition(":")
            value = value.split("|", 1)[-1]
            if kind == "ip":
                self._asset_resolver.resolve_ip_to_host(value)
            campaign_key = f"{theme}|{kind}:{value}"
            # Campaign reuse is intentionally independent of the story set and
            # observation digest. Stories/roles can change as the same host
            # progresses through later kill-chain stages; those stages must
            # extend the existing host campaign instead of creating a sibling.
            return theme, campaign_key[:200], token

        # No entity survived filtering — anchor the key on the earliest alert so
        # a case can still be reused deterministically within the window.
        anchor = sorted(str(alert_id) for alert_id in alert_ids)[0] if alert_ids else "none"
        return theme, f"{theme}|alert:{anchor}", ""

    def _build_payload(
        self,
        *,
        tenant_id: uuid.UUID,
        component: Component,
        members: Sequence[Observation],
        canonical: Sequence[str],
        by_alert: Mapping[str, Mapping[str, Any]],
        attack_chain_hint: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        attack_chain_hint = attack_chain_hint or detect_attack_chain_campaign(component, members)
        theme, campaign_key, primary = self._campaign_identity(
            members,
            canonical,
            by_alert,
            attack_chain_hint=attack_chain_hint,
        )

        severities = [
            str(by_alert[a]["severity"] or "medium").lower() for a in canonical if a in by_alert
        ]
        severity = max(severities, key=lambda s: _SEVERITY_RANK.get(s, 2), default="medium")

        techniques: list[str] = []
        for observation in members:
            for technique in observation.techniques:
                if technique not in techniques:
                    techniques.append(technique)

        roles = sorted({o.role for o in members if o.role})
        title_entities = _rank_title_entities(members)
        title = build_case_title(theme, title_entities, _dominant_rule_names(members))

        # A short, readable summary — not the observation dump.
        #
        # Every observation used to be concatenated straight into
        # ``description`` (up to 8000 characters, one line per observation,
        # duplicates included), which the case header then rendered as one wall
        # of text. The Observations tab already lists each observation with its
        # alerts, so the description only has to answer "what is this, how big
        # is it, and when", plus a bounded, de-duplicated rule roll-up for
        # anyone reading the case without opening the console.
        ordered = sorted(
            members,
            key=lambda o: (o.first_seen or datetime.min.replace(tzinfo=UTC), o.key),
        )
        first_seen = next((o.first_seen for o in ordered if o.first_seen), None)
        last_seen = next(
            (
                o.last_seen or o.first_seen
                for o in reversed(ordered)
                if (o.last_seen or o.first_seen)
            ),
            None,
        )
        alert_total = sum(len(o.alert_ids) for o in ordered)
        rule_counts: Counter[str] = Counter()
        for observation in ordered:
            for rule in observation.rule_names or [observation.key]:
                rule_counts[rule] += 1

        anchor = f" on {primary}" if primary else ""
        narrative = [
            f"{title}.",
            "",
            f"Graph correlation grouped {len(ordered)} observation(s) from {alert_total} alert(s)"
            f"{anchor} into one campaign, {_short_window(first_seen, last_seen)}.",
            "",
            f"Correlation score: {component.score} (L1 entity overlap + L2 context + L3 graph path)",
            f"Observations merged: {len(ordered)}",
            f"Roles: {', '.join(roles) or 'n/a'}",
            f"Primary entity: {primary or 'n/a'}",
        ]
        if rule_counts:
            top_rules = rule_counts.most_common(_MAX_SUMMARY_RULES)
            narrative.append("")
            narrative.append(f"Rules ({len(rule_counts)} distinct):")
            for rule, count in top_rules:
                narrative.append(f"- {rule}" + (f" (×{count})" if count > 1 else ""))
            hidden = len(rule_counts) - len(top_rules)
            if hidden > 0:
                narrative.append(f"- +{hidden} more rule(s), listed in the Observations tab")
        narrative.append("")
        narrative.append(
            "Created by the graph correlation engine (normalizer"
            f" v{settings.normalizer_version}, θ={settings.theta})."
            " Per-observation detail, alert ids and timings live in the Observations tab."
        )

        return {
            "campaign_key": campaign_key,
            "campaign_theme": theme,
            "score": component.score,
            "normalizer_version": settings.normalizer_version,
            "related_alert_ids": [str(a) for a in canonical],
            "title": title,
            "description": "\n".join(narrative)[:2000],
            "severity": severity,
            "mitre_techniques": techniques[:50],
            "entity_matches": _entity_matches(members),
            "observations": [
                {
                    "observation_id": o.key,
                    "role": o.role,
                    "alert_ids": list(o.alert_ids),
                    "techniques": list(o.techniques),
                    "first_seen": o.first_seen.isoformat() if o.first_seen else None,
                    "last_seen": o.last_seen.isoformat() if o.last_seen else None,
                    "time_quality": o.time_quality,
                }
                for o in members
            ],
            "correlated_at": datetime.now(UTC).isoformat(),
            "source": "correlation-engine",
            "tenant_id_hint": str(tenant_id),
        }

    # ── persistence of the engine's own bookkeeping ───────────────────────
    async def _persist_observations(
        self,
        tenant_id: uuid.UUID,
        observations: Sequence[Observation],
        *,
        rebuild_fast_path: bool = False,
    ) -> None:
        rows = [
            (
                tenant_id,
                o.key,
                o.alert_ids,
                o.role,
                json.dumps(o.techniques),
                json.dumps(o.hosts),
                json.dumps(o.users),
                json.dumps(o.ips),
                json.dumps(o.domains),
                json.dumps(o.hashes),
                json.dumps(o.process_guids),
                o.first_seen,
                o.last_seen,
                o.time_quality,
                settings.normalizer_version,
                # Weighted `kind:value` keys. The candidate list rebuilds L3
                # from the ledger, so it needs the same tokens this engine
                # scores — entity buckets alone lose hash / process_guid.
                json.dumps(sorted(o.tokens)),
                # L1 is a weighted sum and L2 is story / kill-chain driven, so
                # the ledger has to carry those inputs too for an offline
                # rebuild to produce the same number.
                json.dumps({k.token: k.weight for k in o.keys if k.weight > 0}),
                json.dumps(list(o.stories)),
                json.dumps(list(o.kill_chain)),
                json.dumps(list(o.process_names)),
                json.dumps(list(o.urls)),
                json.dumps(list(o.files)),
                json.dumps(list(o.registry_keys)),
                json.dumps(list(o.commands)),
                json.dumps(o.entity_artifacts),
                o.catalog_version,
                o.schema_hash,
                o.search_hash,
                o.role_family,
                o.role_detail,
                o.c2_family,
                json.dumps([
                    {
                        "window_id": window.window_id,
                        "earliest": window.earliest,
                        "latest": window.latest,
                        "search_time": window.search_time,
                        "configured_earliest": window.configured_earliest,
                        "configured_latest": window.configured_latest,
                        "source": window.source,
                        "rule_id": window.rule_id,
                        "rule_name": window.rule_name,
                        "duration_seconds": window.duration_seconds,
                        "quality": window.quality,
                        "specificity": window.specificity,
                        "normalizer_version": window.normalizer_version,
                        "alert_ids": list(window.alert_ids),
                        "score_contribution": 0,
                    }
                    for window in o.search_windows
                ]),
            )
            for o in observations
        ]
        column_names = (
            "tenant_id", "observation_key", "alert_ids", "role", "techniques",
            "hosts", "users", "ips", "domains", "hashes", "process_guids",
            "first_seen", "last_seen", "time_quality", "normalizer_version",
            "tokens", "token_weights", "stories", "kill_chain", "process_names",
            "urls", "files", "registry_keys", "commands", "entity_artifacts",
            "catalog_version", "schema_hash", "search_hash", "role_family",
            "role_detail", "c2_family", "search_windows",
        )
        json_indexes = set(range(4, 11)) | set(range(15, 25)) | {31}
        records: list[dict[str, Any]] = []
        for row in rows:
            values = list(row)
            for index in json_indexes:
                if isinstance(values[index], str):
                    values[index] = json.loads(values[index])
            records.append(dict(zip(column_names, values, strict=True)))
        records_json = json.dumps(records, default=str)
        persist_started = time.perf_counter()
        # Keep loser IDs in observation provenance; canonical membership is filtered separately.
        alert_union = """
        SELECT DISTINCT member
            FROM unnest(correlation_observations.alert_ids || EXCLUDED.alert_ids)
                     AS t(member)
            JOIN alerts a
                ON a.tenant_id = $1
             AND a.id = member
    """
        success = await safe_execute(
            self._pool,
            f"""
            WITH incoming AS (
                SELECT *
                  FROM jsonb_to_recordset($2::jsonb) AS source(
                    tenant_id uuid, observation_key text, alert_ids uuid[], role text,
                    techniques jsonb, hosts jsonb, users jsonb, ips jsonb, domains jsonb,
                    hashes jsonb, process_guids jsonb, first_seen timestamptz,
                    last_seen timestamptz, time_quality text, normalizer_version text,
                    tokens jsonb, token_weights jsonb, stories jsonb, kill_chain jsonb,
                    process_names jsonb, urls jsonb, files jsonb, registry_keys jsonb,
                    commands jsonb, entity_artifacts jsonb, catalog_version text,
                    schema_hash text, search_hash text, role_family text,
                    role_detail text, c2_family text, search_windows jsonb
                  )
                 WHERE tenant_id=$1
            )
            INSERT INTO correlation_observations
                (tenant_id, observation_key, alert_ids, role, techniques,
                 hosts, users, ips, domains, hashes, process_guids,
                 first_seen, last_seen, time_quality, normalizer_version, tokens,
                 token_weights, stories, kill_chain, process_names, urls, files,
                 registry_keys, commands, entity_artifacts, catalog_version,
                 schema_hash, search_hash, role_family, role_detail, c2_family,
                 search_windows, created_at, updated_at)
            SELECT tenant_id, observation_key, alert_ids, role, techniques,
                   hosts, users, ips, domains, hashes, process_guids,
                   first_seen, last_seen, time_quality, normalizer_version, tokens,
                   token_weights, stories, kill_chain, process_names, urls, files,
                   registry_keys, commands, entity_artifacts, catalog_version,
                   schema_hash, search_hash, role_family, role_detail, c2_family,
                   search_windows, now(), now()
              FROM incoming
            ON CONFLICT (tenant_id, observation_key)
            DO UPDATE SET alert_ids = ARRAY({alert_union}),
                          role = EXCLUDED.role,
                          techniques = EXCLUDED.techniques,
                          hosts = EXCLUDED.hosts,
                          users = EXCLUDED.users,
                          ips = EXCLUDED.ips,
                          domains = EXCLUDED.domains,
                          hashes = EXCLUDED.hashes,
                          process_guids = EXCLUDED.process_guids,
                          tokens = EXCLUDED.tokens,
                          token_weights = EXCLUDED.token_weights,
                          stories = EXCLUDED.stories,
                          kill_chain = EXCLUDED.kill_chain,
                          process_names = EXCLUDED.process_names,
                          urls = EXCLUDED.urls,
                          files = EXCLUDED.files,
                          registry_keys = EXCLUDED.registry_keys,
                          commands = EXCLUDED.commands,
                          entity_artifacts = EXCLUDED.entity_artifacts,
                          catalog_version = EXCLUDED.catalog_version,
                          schema_hash = EXCLUDED.schema_hash,
                          search_hash = EXCLUDED.search_hash,
                          role_family = EXCLUDED.role_family,
                          role_detail = EXCLUDED.role_detail,
                          c2_family = EXCLUDED.c2_family,
                          search_windows = EXCLUDED.search_windows,
                          time_quality = CASE
                              WHEN correlation_observations.time_quality = 'first_event'
                                OR EXCLUDED.time_quality = 'first_event'
                              THEN 'first_event'
                              ELSE 'alert_time_fallback'
                          END,
                          first_seen = CASE
                              WHEN correlation_observations.time_quality = 'first_event'
                               AND EXCLUDED.time_quality = 'first_event'
                              THEN LEAST(correlation_observations.first_seen, EXCLUDED.first_seen)
                              WHEN correlation_observations.time_quality = 'first_event'
                              THEN correlation_observations.first_seen
                              WHEN EXCLUDED.time_quality = 'first_event'
                              THEN EXCLUDED.first_seen
                              ELSE LEAST(correlation_observations.first_seen, EXCLUDED.first_seen)
                          END,
                          last_seen = CASE
                              WHEN correlation_observations.time_quality = 'first_event'
                               AND EXCLUDED.time_quality = 'first_event'
                              THEN GREATEST(correlation_observations.last_seen, EXCLUDED.last_seen)
                              WHEN correlation_observations.time_quality = 'first_event'
                              THEN correlation_observations.last_seen
                              WHEN EXCLUDED.time_quality = 'first_event'
                              THEN EXCLUDED.last_seen
                              ELSE GREATEST(correlation_observations.last_seen, EXCLUDED.last_seen)
                          END,
                          normalizer_version = EXCLUDED.normalizer_version,
                          updated_at = now()
            """,
            tenant_id,
            records_json,
            operation_name="persist_observations_bulk",
        )
        duration_ms = round((time.perf_counter() - persist_started) * 1000, 1)
        logger.info(
            "correlation.observations_persisted",
            tenant=str(tenant_id),
            observations=len(rows),
            duration_ms=duration_ms,
            rebuild_fast_path=rebuild_fast_path,
        )
        if not success and rows:
            logger.warning("engine.observation_persist_failed", count=len(rows), duration_ms=duration_ms)

    async def _repair_case_coverage(
        self,
        tenant_id: uuid.UUID,
        *,
        freq: Mapping[tuple[str, str], int],
        common: Iterable[str],
    ) -> int:
        """Re-observe cased alerts that the ledger no longer lists.

        The case graph is rebuilt from ``correlation_observations``, and
        ``_load_context`` deliberately skips cased alerts, so a cased alert can
        only stay in the ledger through the union on its *old* row. When that
        row is rewritten under a different key (grouping changed, normalizer
        bump) or lost, the case keeps its alerts but loses their observations:
        ``GET /cases/{id}/correlation`` then renders an empty graph while every
        alert is still there. Measured on the case-2 dataset: 10 of 15 case
        alerts had no ledger row, and the graph fell to one observation at
        score 0.

        Restoring the invariant "every alert with a payload belongs to exactly
        one observation" makes the case view self-healing instead of dependent
        on the history of its rows. Returns the number of alerts re-observed.
        """

        rows = await safe_fetch(
            self._pool,
            """
            SELECT a.id, a.title, a.severity, a.rule_name, a.funnel_stage,
                   a.case_id, a.created_at, a.tags, a.llm_payload
              FROM alerts a
             WHERE a.tenant_id = $1
               AND a.case_id IS NOT NULL
               AND a.canonical_alert_id IS NULL
               AND a.funnel_stage IS DISTINCT FROM 'deduplicated'
               AND a.llm_payload IS NOT NULL
               AND NOT EXISTS (
                     SELECT 1 FROM correlation_observations o
                      WHERE o.tenant_id = a.tenant_id
                        AND a.id = ANY(o.alert_ids)
                   )
             ORDER BY a.created_at ASC
             LIMIT $2
            """,
            tenant_id,
            settings.max_alerts_per_cycle,
            operation_name="repair_case_coverage",
        )
        if not rows:
            return 0

        try:
            extracted = await self._extract_all(tenant_id, rows, freq=freq, common=common, audit=True)
            overrides = await self._load_role_overrides(tenant_id)
            mitre_technique_roles, mitre_tactic_roles = await self._load_mitre_role_maps()
            repaired = group_observations(self._observations(
                rows,
                extracted,
                overrides,
                mitre_technique_roles,
                mitre_tactic_roles,
            ))
            await self._persist_observations(tenant_id, repaired)
        except Exception as exc:  # noqa: BLE001 — repair is best-effort
            logger.warning("engine.case_coverage_repair_failed", error=str(exc))
            return 0

        covered = sum(len(observation.alert_ids) for observation in repaired)
        logger.info(
            "engine.case_coverage_repaired",
            tenant=str(tenant_id),
            alerts=covered,
            observations=len(repaired),
        )
        return covered

    async def _mark(
        self,
        tenant_id: uuid.UUID,
        alert_ids: Sequence[uuid.UUID],
        state: str,
        *,
        reason: str | None = None,
    ) -> None:
        """Set the engine state, never downgrading a case-linked alert.

        ``no_case`` is a *negative* decision and must never overwrite a
        ``cased`` alert: a soft-dedup winner can be listed as the representative
        of several components, and a later skipped component must not undo the
        case it was already linked to.
        """
        if not alert_ids:
            return
        if state in {"no_case", "deferred"}:
            decision_reason = reason or (
                "terminal_no_case" if state == "no_case" else "deferred_evidence"
            )
            fingerprint = evidence_fingerprint(tenant_id, alert_ids, decision_reason)
            retry_ready = await self._retry_columns_ready(tenant_id)
            if state == "deferred" and retry_ready:
                retry_base = max(60, int(getattr(settings, "retry_base_seconds", 60)))
                retry_max = max(retry_base, int(getattr(settings, "retry_max_seconds", 3600)))
                success = await safe_execute(
                    self._pool,
                    """
                    UPDATE alerts
                       SET correlation_state = 'deferred',
                           correlation_decision_reason = $3,
                           correlation_retry_at = now() + make_interval(
                               secs => LEAST(
                                   $4::double precision * pow(2, LEAST(correlation_retry_count, 10)),
                                   $5::double precision
                               )
                           ),
                           correlation_retry_count = correlation_retry_count + 1,
                           correlation_evidence_fingerprint = $6,
                           correlation_owner = NULL,
                           correlation_claimed_at = NULL,
                           updated_at = now()
                     WHERE tenant_id = $1 AND id = ANY($2::uuid[])
                       AND case_id IS NULL
                       AND correlation_state IS DISTINCT FROM 'cased'
                       AND correlation_state IS DISTINCT FROM 'suppressed'
                    """,
                    tenant_id,
                    list(alert_ids),
                    decision_reason,
                    float(retry_base),
                    float(retry_max),
                    fingerprint,
                    operation_name="mark_alerts_deferred",
                )
            elif state == "deferred":
                success = await safe_execute(
                    self._pool,
                    """
                    UPDATE alerts
                       SET correlation_state = 'no_case',
                           correlation_owner = NULL,
                           correlation_claimed_at = NULL,
                           correlation_evidence_version = $3,
                           correlation_no_case_at = COALESCE(correlation_no_case_at, now()),
                           updated_at = now()
                     WHERE tenant_id = $1 AND id = ANY($2::uuid[])
                       AND case_id IS NULL
                       AND correlation_state IS DISTINCT FROM 'cased'
                       AND correlation_state IS DISTINCT FROM 'suppressed'
                    """,
                    tenant_id,
                    list(alert_ids),
                    settings.normalizer_version,
                    operation_name="mark_alerts_no_case_legacy_schema",
                )
            else:
                success = await safe_execute(
                    self._pool,
                    """
                    UPDATE alerts
                       SET correlation_state = 'no_case',
                           correlation_decision_reason = $3,
                           correlation_retry_at = NULL,
                           correlation_evidence_fingerprint = $4,
                           correlation_owner = NULL,
                           correlation_claimed_at = NULL,
                           correlation_evidence_version = $5,
                           correlation_no_case_at = COALESCE(correlation_no_case_at, now()),
                           updated_at = now()
                     WHERE tenant_id = $1 AND id = ANY($2::uuid[])
                       AND case_id IS NULL
                       AND correlation_state IS DISTINCT FROM 'cased'
                       AND correlation_state IS DISTINCT FROM 'suppressed'
                    """,
                    tenant_id,
                    list(alert_ids),
                    decision_reason,
                    fingerprint,
                    settings.normalizer_version,
                    operation_name="mark_alerts_no_case",
                )
        else:
            success = await safe_execute(
                self._pool,
                """
                UPDATE alerts
                   SET correlation_state = $3, updated_at = now()
                 WHERE tenant_id = $1 AND id = ANY($2::uuid[])
                   AND case_id IS NULL
                """,
                tenant_id,
                list(alert_ids),
                state,
                operation_name=f"mark_alerts_{state}",
            )
        if not success:
            logger.warning("engine.mark_failed", state=state, count=len(alert_ids))

    async def _reconcile_hidden_losers(self, tenant_id: uuid.UUID) -> int:
        """Keep hidden losers out of the Case cache without erasing the ledger."""
        rows = await safe_fetch(
            self._pool,
            """
            SELECT id
              FROM alerts
             WHERE tenant_id = $1
               AND (
                     funnel_stage = 'deduplicated'
                  OR canonical_alert_id IS NOT NULL
               )
            """,
            tenant_id,
            operation_name="load_hidden_losers",
        )
        loser_ids = [row["id"] for row in rows]
        if not loser_ids:
            return 0

        # The observation ledger keeps loser ids (witnesses attach to it).
        # ``aisoc_cases.alert_ids`` is only the canonical member cache.
        await safe_execute(
            self._pool,
            """
            UPDATE aisoc_cases c
               SET alert_ids = ARRAY(
                     SELECT x
                       FROM unnest(COALESCE(c.alert_ids, '{}'::uuid[])) AS t(x)
                      WHERE NOT (x = ANY($2::uuid[]))
                   ),
                   updated_at = now()
             WHERE c.tenant_id = $1
               AND c.alert_ids && $2::uuid[]
            """,
            tenant_id,
            loser_ids,
            operation_name="remove_losers_from_case_cache",
        )

        return len(loser_ids)

    async def _cleanup_invalid_correlation_cases(
        self,
        tenant_id: uuid.UUID,
        *,
        preserve_case_ids: Sequence[str] = (),
    ) -> int:
        """Flag graph-correlation Cases left with zero canonical members.

        Cases are never deleted and alerts are never detached here. A Case that
        lost all canonical members is tagged ``needs_review`` for an analyst and
        an audit entry is appended; every other Case is left untouched.
        """
        preserve = {str(case_id) for case_id in preserve_case_ids}
        rows = await safe_fetch(
            self._pool,
            """
            SELECT c.id,
                   count(a.id) FILTER (
                       WHERE a.funnel_stage IS DISTINCT FROM 'deduplicated'
                         AND a.funnel_stage IS DISTINCT FROM 'suppressed'
                         AND a.correlation_state IS DISTINCT FROM 'suppressed'
                         AND a.canonical_alert_id IS NULL
                   ) AS canonical_members
              FROM aisoc_cases c
              LEFT JOIN alerts a
                ON a.tenant_id = c.tenant_id AND a.case_id = c.id
             WHERE c.tenant_id = $1
               AND (c.created_by = 'correlation-engine'
                    OR c.creation_method = 'graph_correlation')
             GROUP BY c.id
            """,
            tenant_id,
            operation_name="find_invalid_correlation_cases",
        )

        flagged = 0
        for row in rows:
            case_id = str(row["id"])
            if case_id in preserve:
                continue
            canonical_members = int(row["canonical_members"] or 0)
            if canonical_members >= 1:
                continue

            async def _transaction_body(
                conn,
                current_case_id: str = case_id,
                current_canonical_members: int = canonical_members,
            ) -> None:
                await conn.execute(
                    "SELECT set_config('app.current_tenant_id', $1, true)",
                    str(tenant_id),
                )
                trace_id = uuid.uuid4()
                audit_id = uuid.uuid4()
                created_at = datetime.now(UTC)

                latest = await conn.fetchrow(
                    """
                    SELECT entry_hash
                      FROM audit_log
                     WHERE tenant_id = $1
                       AND entry_hash IS NOT NULL
                     ORDER BY created_at DESC, id DESC
                     LIMIT 1
                    """,
                    tenant_id,
                )
                prev_hash = latest["entry_hash"] if latest else None

                changes = {
                    "creation_method": "graph_correlation",
                    "canonical_member_count_before": current_canonical_members,
                    "trigger": "needs_review_ungrouped",
                    "trace_id": str(trace_id),
                }
                metadata = {
                    "trace_id": str(trace_id),
                    "workflow": "correlation_cleanup",
                }
                entry_hash = _cleanup_audit_entry_hash(
                    prev_hash=prev_hash,
                    row_id=audit_id,
                    tenant_id=tenant_id,
                    action="correlation.case_needs_review",
                    resource="case",
                    resource_id=current_case_id,
                    changes=changes,
                    metadata=metadata,
                    created_at=created_at,
                )

                await conn.execute(
                    """
                    INSERT INTO audit_log (
                        id, tenant_id, action, resource, resource_id,
                        changes, metadata, created_at, prev_hash, entry_hash
                    ) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8, $9, $10)
                    """,
                    audit_id,
                    tenant_id,
                    "correlation.case_needs_review",
                    "case",
                    current_case_id,
                    json.dumps(changes),
                    json.dumps(metadata),
                    created_at,
                    prev_hash,
                    entry_hash,
                )

                await conn.execute(
                    """
                    UPDATE aisoc_cases
                       SET tags = COALESCE(tags, '{}'::jsonb)
                                  || '{"needs_review": true, "ungrouped": true}'::jsonb,
                           updated_at = now()
                     WHERE tenant_id = $1 AND id = $2
                    """,
                    tenant_id,
                    uuid.UUID(current_case_id),
                )

            if await safe_transaction(
                self._pool,
                _transaction_body,
                operation_name="flag_invalid_correlation_case",
            ):
                flagged += 1

        return flagged

    async def _drain_case_entity_rebuild_queue(self, tenant_id: uuid.UUID) -> int:
        """Drain Cases dirtied by alert membership or Observation changes."""
        rows = await safe_fetch(
            self._pool,
            """
            SELECT case_id, queued_at
              FROM case_entity_rebuild_queue
             WHERE tenant_id = $1
             ORDER BY queued_at ASC
             LIMIT 500
            """,
            tenant_id,
            operation_name="case_entity_rebuild_queue_load",
        )
        rebuilt = 0
        for row in rows:
            case_id = uuid.UUID(str(row["case_id"]))
            try:
                await self._reconcile_observation_membership(tenant_id, case_id)
                await rebuild_case_entity_projection(self._pool, tenant_id, case_id)
                await safe_execute(
                    self._pool,
                    "DELETE FROM case_entity_rebuild_queue WHERE tenant_id=$1 AND case_id=$2 AND queued_at <= $3",
                    tenant_id,
                    case_id,
                    row["queued_at"],
                    operation_name="case_entity_rebuild_queue_ack",
                )
                rebuilt += 1
            except Exception as exc:  # noqa: BLE001 — dirty cases remain queued
                logger.warning(
                    "engine.case_entity_rebuild_failed",
                    tenant=str(tenant_id),
                    case_id=str(case_id),
                    error=str(exc),
                )
        return rebuilt

    async def _reconcile_observation_membership(
        self,
        tenant_id: uuid.UUID,
        case_id: uuid.UUID,
    ) -> int:
        """Rebuild case-scoped Observation members from alert ownership."""
        member_count = 0

        async def _rebuild(conn: Any) -> None:
            nonlocal member_count
            await conn.execute(
                "DELETE FROM case_observation_members WHERE tenant_id=$1 AND case_id=$2",
                tenant_id,
                case_id,
            )
            rows = await conn.fetch(
                """
                INSERT INTO case_observation_members
                    (tenant_id, case_id, observation_key, alert_id, updated_at)
                SELECT o.tenant_id, a.case_id, o.observation_key, a.id, now()
                  FROM correlation_observations o
                  JOIN alerts a
                    ON a.tenant_id = o.tenant_id
                   AND a.id = ANY(o.alert_ids)
                 WHERE o.tenant_id = $1
                   AND a.case_id = $2
                   AND a.canonical_alert_id IS NULL
                   AND a.funnel_stage IS DISTINCT FROM 'deduplicated'
                ON CONFLICT DO NOTHING
                RETURNING alert_id
                """,
                tenant_id,
                case_id,
            )
            member_count = len(rows)

        await safe_transaction(
            self._pool,
            _rebuild,
            operation_name="reconcile_case_observation_members",
        )
        return member_count

    async def _link_case(
        self,
        tenant_id: uuid.UUID,
        *,
        case_id: str,
        canonical: Sequence[uuid.UUID],
        deduplicated: Sequence[uuid.UUID],
        rebuild_derived: bool = True,
    ) -> None:
        """Write case membership back onto the alerts (single transaction)."""
        async def _transaction_body(conn) -> None:
            # The API may have returned before a competing assignment or closure.
            # Serialize membership changes and fail the whole stale handoff.
            target = await conn.fetchval(
                """SELECT id FROM aisoc_cases WHERE tenant_id=$1 AND id=$2
                   AND status NOT IN ('closed','resolved') FOR UPDATE""",
                tenant_id, uuid.UUID(str(case_id)),
            )
            if target is None or set(canonical).intersection(deduplicated):
                raise CaseClientError("inactive Case or conflicting membership")
            if canonical:
                linked = await conn.execute(
                    """
                    UPDATE alerts
                       SET case_id = $3,
                           funnel_stage = CASE
                               WHEN funnel_stage IN ('jira_pushed', 'ready_for_jira') THEN funnel_stage
                               ELSE 'cased'
                           END,
                           correlation_state = 'cased',
                           tags = (
                               SELECT COALESCE(jsonb_agg(DISTINCT v), '[]'::jsonb)
                                 FROM jsonb_array_elements_text(
                                   COALESCE(tags, '[]'::jsonb)
                                   || '["agentic-promoted","reportable","correlation-engine"]'::jsonb
                                 ) AS t(v)
                           ),
                           status = CASE WHEN status IN ('new', 'triaging') THEN 'in_progress' ELSE status END,
                           updated_at = now()
                     WHERE tenant_id = $1 AND id = ANY($2::uuid[])
                       AND funnel_stage IS DISTINCT FROM 'suppressed'
                       AND correlation_state IS DISTINCT FROM 'suppressed'
                       AND canonical_alert_id IS NULL
                    """,
                    tenant_id,
                    list(canonical),
                    uuid.UUID(str(case_id)),
                )
                if linked != f"UPDATE {len(set(canonical))}":
                    raise CaseClientError("canonical ownership changed")
            if deduplicated:
                # Losers stay hidden occurrence rows and never become case
                # members. They are linked to this Case as witnesses instead of
                # having their case_id cleared or funnel_stage rewritten.
                await attach_case_witnesses(
                    conn,
                    tenant_id,
                    case_id,
                    canonical,
                    witness_ids=deduplicated,
                )

            # ``aisoc_cases.alert_ids`` is the console's fast list; ownership
            # lives on ``alerts.case_id``. The API can only stamp the ids it
            # received, so an engine write after that call left the two out
            # of step (workspace said 13 linked alerts while 15 alerts
            # pointed at the case). Reconcile the cache from ownership here,
            # inside the same transaction.
            await conn.execute(
                """
                UPDATE aisoc_cases c
                   SET alert_ids = (
                         SELECT COALESCE(array_agg(a.id ORDER BY a.id), '{}'::uuid[])
                           FROM alerts a
                          WHERE a.tenant_id = $1
                            AND a.case_id = c.id
                            AND a.funnel_stage IS DISTINCT FROM 'deduplicated'
                            AND a.canonical_alert_id IS NULL
                       ),
                       updated_at = now()
                 WHERE c.tenant_id = $1 AND c.id = $2
                """,
                tenant_id,
                uuid.UUID(str(case_id)),
            )

        success = await safe_transaction(
            self._pool,
            _transaction_body,
            operation_name="link_case",
        )
        if success and rebuild_derived:
            try:
                await self._reconcile_observation_membership(
                    tenant_id,
                    uuid.UUID(str(case_id)),
                )
            except Exception as exc:  # noqa: BLE001 — ledger repair must not block case linking
                logger.warning("engine.observation_membership_reconcile_failed", case_id=case_id, error=str(exc))

            try:
                await rebuild_case_entity_projection(
                    self._pool,
                    tenant_id,
                    uuid.UUID(str(case_id)),
                )
            except Exception as exc:  # noqa: BLE001 — derived projection is best-effort
                logger.warning("engine.case_entity_projection_failed", case_id=case_id, error=str(exc))
        elif not success:
            logger.warning(
                "engine.link_case_failed",
                case_id=case_id,
                canonical_count=len(canonical),
                dedup_count=len(deduplicated),
            )
            raise CaseClientError("Case membership transaction failed")

    async def _run_active_case_lane(
        self,
        tenant_id: uuid.UUID,
        observations: Sequence[Observation],
        *,
        client: CaseClient,
        claimed_set: set[str],
        by_alert: Mapping[str, Mapping[str, Any]],
        result: CycleResult,
        defer_derived: bool = False,
    ) -> LaneOutcome:
        """Evaluate new observations against open Case anchors in shadow/enforce."""
        streaming_mode = settings.streaming_correlation_mode

        attached: set[str] = set()
        blocked: set[str] = set()
        candidate_alert_ids: set[str] = set()
        touched_case_ids: set[uuid.UUID] = set()
        pending_by_case: dict[uuid.UUID, list[tuple[str, dict[str, Any]]]] = {}
        for observation in observations:
            canonical_claimed = [
                alert_id
                for alert_id in observation.alert_ids
                if alert_id in claimed_set
                and alert_id in by_alert
                and by_alert[alert_id].get("canonical_alert_id") is None
                and str(by_alert[alert_id].get("funnel_stage") or "") != "deduplicated"
            ]
            if not canonical_claimed:
                continue

            active_candidates = await find_active_case_candidates(
                self._pool,
                tenant_id,
                observation,
                max_candidates=settings.active_case_max_candidates,
                max_anchors_per_case=settings.active_case_max_anchors,
            )
            tier, winner = classify_attach(
                active_candidates,
                threshold=settings.attach_threshold,
                min_evidence_groups=settings.attach_min_evidence_groups,
                ambiguity_margin=settings.attach_ambiguity_margin,
            )
            if tier == AttachTier.STRONG:
                decision = "attach"
                reason = "attach_strong_single_alert"
            elif tier == AttachTier.AMBIGUOUS:
                decision = "candidate"
                reason = "candidate_ambiguous"
            elif tier == AttachTier.WEAK:
                decision = "candidate"
                reason = "candidate_old_evidence" if winner and (winner.age_seconds or 0) > settings.attach_age_tier_2_days * 86400 else "candidate_weak"
            else:
                decision = "no_case"
                reason = "skip_vetoed" if any(candidate.veto for candidate in active_candidates) else "no_matching_active_case"

            if tier in {AttachTier.WEAK, AttachTier.AMBIGUOUS}:
                blocked.update(canonical_claimed)
                candidate_alert_ids.update(canonical_claimed)

            ranked_candidates = sorted(
                active_candidates,
                key=lambda candidate: (-candidate.score, candidate.case_id.hex),
            )
            winner_margin = (
                ranked_candidates[0].score - ranked_candidates[1].score
                if len(ranked_candidates) >= 2
                else None
            )

            for alert_id in canonical_claimed:
                fingerprint = evidence_fingerprint(
                    tenant_id,
                    [alert_id],
                    (
                        f"active_case:{observation.key}:"
                        f"{winner.case_id if winner else tier.value}:"
                        f"{settings.normalizer_version}"
                    ),
                )
                await record_correlation_decision(
                    self._pool,
                    tenant_id=tenant_id,
                    alert_id=uuid.UUID(alert_id),
                    observation_key=observation.key,
                    lane="active_case",
                    mode=streaming_mode,
                    decision=decision,
                    tier=tier.value,
                    candidates=active_candidates,
                    winner=winner,
                    reason_code=reason,
                    event_time_source=observation.time_quality,
                    normalizer_version=settings.normalizer_version,
                    catalog_version=observation.catalog_version,
                    evidence_fingerprint=fingerprint,
                    worker_id=settings.owner,
                    budget_truncated=len(active_candidates) >= settings.active_case_max_candidates,
                    candidate_count=len(active_candidates),
                    candidate_cap=settings.active_case_max_candidates,
                    winner_margin=winner_margin,
                    override_reason=reason,
                )

                if streaming_mode != "enforce" or tier != AttachTier.STRONG or winner is None:
                    continue

                component = Component(
                    observation_keys=[observation.key],
                    alert_ids=[alert_id],
                    score=winner.score,
                )
                payload = self._build_payload(
                    tenant_id=tenant_id,
                    component=component,
                    members=[observation],
                    canonical=[alert_id],
                    by_alert=by_alert,
                )
                payload.update(
                    {
                        "target_case_id": str(winner.case_id),
                        "attachment_source": "active_case",
                        "evidence_fingerprint": fingerprint,
                    }
                )
                target_case_id = uuid.UUID(str(winner.case_id))
                pending_by_case.setdefault(target_case_id, []).append((alert_id, payload))

        severity_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        for target_case_id, pending in pending_by_case.items():
            alert_ids = [alert_id for alert_id, _ in pending]
            payload = dict(pending[0][1])
            payload["target_case_id"] = str(target_case_id)
            payload["related_alert_ids"] = alert_ids
            payload["score"] = max(int(item.get("score") or 0) for _, item in pending)
            payload["severity"] = max(
                (item.get("severity") or "medium" for _, item in pending),
                key=lambda value: severity_rank.get(str(value), 2),
            )
            for list_field in ("mitre_techniques", "entity_matches", "observations"):
                merged: list[Any] = []
                seen: set[str] = set()
                for _, item in pending:
                    for value in item.get(list_field) or []:
                        marker = json.dumps(value, sort_keys=True, default=str)
                        if marker not in seen:
                            seen.add(marker)
                            merged.append(value)
                payload[list_field] = merged
            payload["evidence_fingerprint"] = evidence_fingerprint(
                tenant_id,
                alert_ids,
                f"active_case_batch:{target_case_id}:{settings.normalizer_version}",
            )

            try:
                response = await client.create_from_correlation(payload)
                case_id = str(response.get("id") or "")
                if not case_id:
                    raise CaseClientError("response missing case id")
                await self._link_case(
                    tenant_id,
                    case_id=case_id,
                    canonical=[uuid.UUID(alert_id) for alert_id in alert_ids],
                    deduplicated=[],
                    rebuild_derived=not defer_derived,
                )
                if defer_derived:
                    touched_case_ids.add(uuid.UUID(case_id))
            except (CaseClientError, ValueError) as exc:
                logger.warning(
                    "engine.active_case_batch_attach_failed",
                    tenant=str(tenant_id),
                    alert_count=len(alert_ids),
                    target_case_id=str(target_case_id),
                    error=str(exc),
                )
                result.errors += len(alert_ids)
                await self._mark(tenant_id, [uuid.UUID(alert_id) for alert_id in alert_ids], "error")
                continue

            attached.update(alert_ids)
            result.cases_reused += 1
            result.alerts_linked += len(alert_ids)
            result.notes.append(
                f"active_case_batch:{target_case_id}:{len(alert_ids)}"
            )

        if defer_derived:
            for case_id in touched_case_ids:
                try:
                    await self._reconcile_observation_membership(tenant_id, case_id)
                    await rebuild_case_entity_projection(self._pool, tenant_id, case_id)
                except Exception as exc:  # noqa: BLE001 — projection is retried by the case queue
                    logger.warning(
                        "engine.rebuild_deferred_projection_failed",
                        tenant=str(tenant_id),
                        case_id=str(case_id),
                        error=str(exc)[:200],
                    )

        return LaneOutcome(
            attached_alert_ids=frozenset(attached),
            blocked_alert_ids=frozenset(blocked),
            candidate_alert_ids=frozenset(candidate_alert_ids),
        )

    async def _backfill_missing_observations(
        self,
        tenant_id: uuid.UUID,
        *,
        limit: int,
    ) -> int:
        """Observe retained canonical alerts missing from the durable ledger."""
        rows = await safe_fetch(
            self._pool,
            """
            SELECT alerts.id, alerts.title, alerts.severity, alerts.rule_name,
                   alerts.funnel_stage, alerts.case_id, alerts.created_at,
                   alerts.tags, alerts.llm_payload
              FROM alerts
             WHERE alerts.tenant_id = $1
               AND alerts.llm_payload IS NOT NULL
               AND alerts.canonical_alert_id IS NULL
               AND alerts.funnel_stage IS DISTINCT FROM 'deduplicated'
               AND COALESCE(alerts.disposition, '') NOT IN
                   ('false_positive', 'benign', 'benign_true_positive')
               AND (
                     NULLIF(BTRIM(COALESCE(alerts.disposition, '')), '') IS NOT NULL
                  OR alerts.created_at <= now() - make_interval(secs => $3)
               )
               AND NOT EXISTS (
                   SELECT 1
                     FROM correlation_observations observations
                    WHERE observations.tenant_id = alerts.tenant_id
                      AND alerts.id = ANY(observations.alert_ids)
               )
             ORDER BY alerts.created_at ASC, alerts.id ASC
             LIMIT $2
            """,
            tenant_id,
            limit,
            settings.triage_grace_seconds,
            operation_name="load_missing_observation_alerts",
        )
        if not rows:
            return 0

        first_pass = await self._extract_all(tenant_id, rows)
        freq = count_keys(first_pass.values())
        common = common_values(freq, total_alerts=len(rows))
        extracted = await self._extract_all(
            tenant_id,
            rows,
            freq=freq,
            common=common,
            audit=True,
        )
        overrides = await self._load_role_overrides(tenant_id)
        technique_roles, tactic_roles = await self._load_mitre_role_maps()
        observations = group_observations(
            self._observations(
                rows,
                extracted,
                overrides,
                technique_roles,
                tactic_roles,
            )
        )
        await self._persist_observations(tenant_id, observations)
        return sum(len(observation.alert_ids) for observation in observations)

    async def _load_alert_rows_for_reassessment(
        self,
        tenant_id: uuid.UUID,
        alert_ids: Sequence[str],
    ) -> dict[str, Mapping[str, Any]]:
        rows = await safe_fetch(
            self._pool,
            """
            SELECT id, title, severity, rule_name, funnel_stage, case_id,
                   canonical_alert_id, created_at, tags, llm_payload
              FROM alerts
             WHERE tenant_id = $1
               AND id = ANY($2::uuid[])
            """,
            tenant_id,
            [uuid.UUID(value) for value in alert_ids],
            operation_name="load_reassessment_alert_rows",
        )
        return {str(row["id"]): row for row in rows}

    async def _run_reassessment_lane(
        self,
        tenant_id: uuid.UUID,
        *,
        client: CaseClient,
        result: CycleResult,
    ) -> LaneOutcome:
        """Process a bounded retained-history cohort for unchanged new evidence."""
        queued = await claim_reassessments(
            self._pool,
            tenant_id,
            owner=settings.owner,
            limit=settings.reassessment_max_alerts_per_cycle,
            claim_ttl_minutes=settings.claim_ttl_minutes,
            triage_grace_seconds=settings.triage_grace_seconds,
        )
        attached: set[str] = set()
        blocked: set[str] = set()
        candidate_alert_ids: set[str] = set()
        for item in queued:
            try:
                historical, trigger = await load_reassessment_pair(
                    self._pool, tenant_id, item
                )
                if not historical or trigger is None:
                    await defer_reassessment(
                        self._pool,
                        tenant_id,
                        item,
                        retry_seconds=settings.reassessment_retry_seconds,
                        error="missing_reassessment_observation",
                    )
                    continue

                observation = historical[0]
                active_candidates = await find_active_case_candidates(
                    self._pool,
                    tenant_id,
                    observation,
                    max_candidates=settings.active_case_max_candidates,
                    max_anchors_per_case=settings.active_case_max_anchors,
                )
                tier, winner = classify_attach(
                    active_candidates,
                    threshold=settings.attach_threshold,
                    min_evidence_groups=settings.attach_min_evidence_groups,
                    ambiguity_margin=settings.attach_ambiguity_margin,
                )
                decision = "no_case"
                reason = "no_matching_reassessment_evidence"
                payload: dict[str, Any] | None = None
                case_target_id: uuid.UUID | None = None
                if tier == AttachTier.STRONG and winner is not None:
                    decision = "attach"
                    reason = "attach_strong_reconsidered_alert"
                    case_target_id = winner.case_id
                elif tier in {AttachTier.WEAK, AttachTier.AMBIGUOUS}:
                    blocked.add(str(item.alert_id))
                    candidate_alert_ids.add(str(item.alert_id))
                    decision = "candidate"
                    reason = (
                        "candidate_ambiguous"
                        if tier == AttachTier.AMBIGUOUS
                        else "candidate_reconsidered_weak"
                    )

                graph = TenantGraph(
                    [observation, trigger],
                    hub_host_absolute=settings.local_hub_absolute,
                    hub_host_ratio=settings.local_hub_ratio,
                    hub_host_min_observations=settings.local_hub_min_observations,
                )
                bridge_pair = score_pair(observation, trigger, graph=graph)
                bridge_alerts = [str(item.alert_id)] + [
                    alert_id
                    for alert_id in trigger.alert_ids
                    if str(alert_id) != str(item.alert_id)
                ]
                if (
                    str(item.alert_id) not in blocked
                    and bridge_pair.veto is None
                    and bridge_pair.total >= settings.theta
                ):
                    bridge_alerts = list(dict.fromkeys(bridge_alerts))
                    by_alert = await self._load_alert_rows_for_reassessment(
                        tenant_id, bridge_alerts
                    )
                    claimable = [
                        alert_id
                        for alert_id in bridge_alerts
                        if alert_id in by_alert
                        and by_alert[alert_id].get("case_id") is None
                        and by_alert[alert_id].get("canonical_alert_id") is None
                        and str(by_alert[alert_id].get("funnel_stage") or "") != "deduplicated"
                    ]
                    if case_target_id is None and len(claimable) >= settings.min_case_alerts:
                        component = Component(
                            observation_keys=[observation.key, trigger.key],
                            alert_ids=claimable,
                            score=bridge_pair.total,
                        )
                        payload = self._build_payload(
                            tenant_id=tenant_id,
                            component=component,
                            members=[observation, trigger],
                            canonical=claimable,
                            by_alert=by_alert,
                        )
                        payload.update(
                            {
                                "attachment_source": "reconsideration",
                                "evidence_fingerprint": item.trigger_fingerprint,
                            }
                        )
                        decision = "new_component"
                        reason = "reconsidered_bridge_component"

                if case_target_id is not None:
                    by_alert = await self._load_alert_rows_for_reassessment(
                        tenant_id, [str(item.alert_id)]
                    )
                    component = Component(
                        observation_keys=[observation.key],
                        alert_ids=[str(item.alert_id)],
                        score=winner.score if winner else 0,
                    )
                    payload = self._build_payload(
                        tenant_id=tenant_id,
                        component=component,
                        members=[observation],
                        canonical=[str(item.alert_id)],
                        by_alert=by_alert,
                    )
                    payload.update(
                        {
                            "target_case_id": str(case_target_id),
                            "attachment_source": "reconsideration",
                            "evidence_fingerprint": item.trigger_fingerprint,
                        }
                    )

                ranked_candidates = sorted(
                    active_candidates,
                    key=lambda candidate: (-candidate.score, candidate.case_id.hex),
                )
                winner_margin = (
                    ranked_candidates[0].score - ranked_candidates[1].score
                    if len(ranked_candidates) >= 2
                    else None
                )
                await record_correlation_decision(
                    self._pool,
                    tenant_id=tenant_id,
                    alert_id=item.alert_id,
                    observation_key=observation.key,
                    lane="reconsider",
                    mode=settings.streaming_correlation_mode,
                    decision=decision,
                    tier=tier.value,
                    candidates=active_candidates,
                    winner=winner,
                    reason_code=reason,
                    event_time_source=observation.time_quality,
                    normalizer_version=settings.normalizer_version,
                    catalog_version=observation.catalog_version,
                    evidence_fingerprint=item.trigger_fingerprint,
                    worker_id=settings.owner,
                    budget_truncated=len(active_candidates)
                    >= settings.active_case_max_candidates,
                    candidate_count=len(active_candidates),
                    candidate_cap=settings.active_case_max_candidates,
                    winner_margin=winner_margin,
                    override_reason=reason,
                )

                if (
                    settings.streaming_correlation_mode == "enforce"
                    and payload is not None
                    and decision in {"attach", "new_component"}
                ):
                    response = await client.create_from_correlation(payload)
                    case_id = str(response.get("id") or "")
                    if not case_id:
                        raise CaseClientError("response missing case id")
                    linked_ids = [uuid.UUID(str(value)) for value in payload["related_alert_ids"]]
                    await self._link_case(
                        tenant_id,
                        case_id=case_id,
                        canonical=linked_ids,
                        deduplicated=[],
                    )
                    attached.update(str(value) for value in linked_ids)
                    result.alerts_linked += len(linked_ids)
                    if response.get("created") is False:
                        result.cases_reused += 1
                    else:
                        result.cases_created += 1

                await complete_reassessment(
                    self._pool,
                    tenant_id,
                    item,
                    normalizer_version=settings.normalizer_version,
                )
            except Exception as exc:  # noqa: BLE001 — queue work is retryable
                await defer_reassessment(
                    self._pool,
                    tenant_id,
                    item,
                    retry_seconds=settings.reassessment_retry_seconds,
                    error=str(exc),
                )
                result.errors += 1
                logger.warning(
                    "engine.reassessment_failed",
                    tenant=str(tenant_id),
                    alert_id=str(item.alert_id),
                    error=str(exc),
                )
        return LaneOutcome(
            attached_alert_ids=frozenset(attached),
            blocked_alert_ids=frozenset(blocked),
            candidate_alert_ids=frozenset(candidate_alert_ids),
        )

    async def _run_rebuild_lane(
        self,
        tenant_id: uuid.UUID,
        *,
        client: CaseClient,
        result: CycleResult,
    ) -> tuple[bool, set[str]]:
        """Process one chronological tenant rebuild batch; return (handled, attached_ids)."""
        phase_cycle = await run_rebuild_phase_cycle(self._pool, tenant_id)
        if phase_cycle.handled and phase_cycle.phase != "building":
            return True, set()

        control = await safe_fetch(
            self._pool,
            """
            SELECT controls.worker_paused,
                   controls.rebuild_generation,
                   jobs.id AS job_id,
                   jobs.state AS job_state
              FROM correlation_tenant_controls controls
              JOIN correlation_rebuild_jobs jobs
                ON jobs.id = controls.reset_job_id
               AND jobs.tenant_id = controls.tenant_id
             WHERE controls.tenant_id = $1
               AND controls.worker_paused = true
               AND jobs.state = 'running'
             LIMIT 1
            """,
            tenant_id,
            operation_name="load_rebuild_control",
        )
        if not control:
            return False, set()

        job = control[0]
        job_id = job["job_id"]
        limit = max(1, int(settings.reassessment_max_alerts_per_cycle))
        batch_started = time.perf_counter()
        logger.info(
            "correlation.rebuild_batch_start",
            tenant=str(tenant_id),
            job_id=str(job_id),
            limit=limit,
        )
        claimed_items = await safe_fetch(
            self._pool,
            """
            WITH next_items AS (
                SELECT items.job_id, items.tenant_id, items.alert_id
                  FROM correlation_rebuild_items items
                  JOIN correlation_tenant_controls controls
                    ON controls.tenant_id = items.tenant_id
                   AND controls.rebuild_generation IS NOT NULL
                 WHERE items.job_id = $1
                   AND items.tenant_id = $2
                   AND (items.state = 'pending'
                        OR (items.state = 'claimed' AND items.lease_expires_at < now()))
                   AND items.attempts < $3
                 ORDER BY items.seq
                 LIMIT $4
                 FOR UPDATE OF items SKIP LOCKED
            )
            UPDATE correlation_rebuild_items items
               SET state = 'claimed', claimed_at = now(), claimed_by = $5,
                   lease_expires_at = now() + make_interval(secs => $6),
                   attempts = items.attempts + 1
              FROM next_items next
             WHERE items.job_id = next.job_id
               AND items.alert_id = next.alert_id
            RETURNING items.alert_id, items.seq, items.event_time
            """,
            job_id,
            tenant_id,
            int(getattr(settings, "rebuild_max_attempts", 3)),
            limit,
            settings.owner,
            int(getattr(settings, "rebuild_lease_seconds", 300)),
            operation_name="claim_rebuild_items",
        )
        if not claimed_items:
            await safe_execute(
                self._pool,
                """
                UPDATE correlation_rebuild_items
                   SET state='failed', processed_at=now(), outcome='failed',
                       last_error=COALESCE(last_error, 'max attempts reached')
                 WHERE job_id=$1 AND tenant_id=$2
                   AND state IN ('pending','claimed')
                   AND attempts >= $3
                """,
                job_id,
                tenant_id,
                int(getattr(settings, "rebuild_max_attempts", 3)),
                operation_name="fail_exhausted_rebuild_items",
            )
            remaining = await safe_fetch(
                self._pool,
                """
                SELECT count(*) AS n
                  FROM correlation_rebuild_items
                 WHERE job_id = $1 AND tenant_id = $2
                   AND state IN ('pending','claimed')
                """,
                job_id,
                tenant_id,
                operation_name="count_rebuild_remaining",
            )
            if remaining and int(remaining[0].get("n") or 0) == 0:
                await safe_execute(
                    self._pool,
                    """
                    UPDATE correlation_rebuild_jobs
                       SET phase='finalizing', progress_percent=95,
                           updated_at=now()
                     WHERE id=$1 AND tenant_id=$2
                    """,
                    job_id,
                    tenant_id,
                    operation_name="complete_rebuild_job",
                )
            return True, set()

        alert_ids = [uuid.UUID(str(row["alert_id"])) for row in claimed_items]
        alert_rows = await safe_fetch(
            self._pool,
            """
            SELECT id, title, severity, rule_name, funnel_stage, case_id,
                   canonical_alert_id, created_at, tags, llm_payload
              FROM alerts
             WHERE tenant_id=$1 AND id=ANY($2::uuid[])
             ORDER BY created_at ASC, id ASC
            """,
            tenant_id,
            alert_ids,
            operation_name="load_rebuild_alert_rows",
        )
        if not alert_rows:
            await safe_execute(
                self._pool,
                """
                UPDATE correlation_rebuild_items
                   SET state='failed', processed_at=now(),
                       outcome='failed', last_error='alert row unavailable'
                 WHERE job_id=$1 AND tenant_id=$2 AND alert_id=ANY($3::uuid[])
                """,
                job_id,
                tenant_id,
                alert_ids,
                operation_name="mark_rebuild_items_failed",
            )
            return True, set()

        overrides = await self._load_role_overrides(tenant_id)
        mitre_roles, mitre_tactics = await self._load_mitre_role_maps()
        first_pass = await self._extract_all(tenant_id, alert_rows)
        freq = count_keys(first_pass.values())
        common = common_values(freq, total_alerts=len(alert_rows))
        extracted = await self._extract_all(
            tenant_id,
            alert_rows,
            freq=freq,
            common=common,
            audit=True,
        )
        projected = await asyncio.to_thread(
            self._observations,
            alert_rows,
            extracted,
            overrides,
            mitre_roles,
            mitre_tactics,
        )
        observations = await asyncio.to_thread(group_observations, projected)
        await self._persist_observations(
            tenant_id,
            observations,
            rebuild_fast_path=True,
        )

        by_alert = {str(row["id"]): row for row in alert_rows}
        claimed_set = {str(value) for value in alert_ids}
        attached: set[str] = set()
        failed_ids: set[str] = set()
        no_case_reasons: dict[str, str] = {}
        component_alert_ids: set[str] = set()
        touched_case_ids: set[uuid.UUID] = set()

        client = self._client
        owns_client = False
        if client is None:
            client = CaseClient()
            await client.__aenter__()
            owns_client = True
        try:
            active_outcome = await self._run_active_case_lane(
                tenant_id,
                observations,
                client=client,
                claimed_set=claimed_set,
                by_alert=by_alert,
                result=result,
                defer_derived=True,
            )
            attached |= set(active_outcome.attached_alert_ids)
            handled_alert_ids = attached | set(active_outcome.blocked_alert_ids)

            graph = await asyncio.to_thread(
                TenantGraph,
                observations,
                hub_host_absolute=settings.local_hub_absolute,
                hub_host_ratio=settings.local_hub_ratio,
                hub_host_min_observations=settings.local_hub_min_observations,
            )
            pairs = await asyncio.to_thread(score_matrix, observations, graph=graph)
            components = await asyncio.to_thread(
                connected_components,
                observations,
                pairs,
                theta=settings.theta,
            )
            owner: dict[str, int] = {}
            planned: list[tuple[Component, list[Observation], list[str]]] = []
            for component_index, component in enumerate(components):
                members = [by_observation for by_observation in observations if by_observation.key in component.observation_keys]
                canonical, _dedup = self._canonicalise(component, by_alert)
                canonical = [value for value in canonical if value not in handled_alert_ids]
                for canonical_id in canonical:
                    owner.setdefault(canonical_id, component_index)
                planned.append((component, members, canonical))

            for component_index, (component, members, canonical) in enumerate(planned):
                canonical = [value for value in canonical if owner.get(value) == component_index]
                canonical_claimed = [value for value in canonical if value in claimed_set]
                component_claimed = [
                    value
                    for value in component.alert_ids
                    if value in claimed_set and value not in handled_alert_ids
                ]
                component_alert_ids.update(component_claimed)
                if len(canonical_claimed) < settings.min_case_alerts:
                    for alert_id in component_claimed:
                        no_case_reasons.setdefault(alert_id, "below_min_case_alerts")
                    continue
                payload = self._build_payload(
                    tenant_id=tenant_id,
                    component=component,
                    members=members,
                    canonical=canonical_claimed,
                    by_alert=by_alert,
                )
                payload.update({
                    "attachment_source": "reconsideration",
                    "evidence_fingerprint": evidence_fingerprint(
                        tenant_id,
                        canonical_claimed,
                        f"rebuild:{job_id}:{component.score}",
                    ),
                })
                fingerprint = evidence_fingerprint(
                    tenant_id,
                    canonical_claimed,
                    f"rebuild:{job_id}:{component.score}",
                )
                for alert_id in canonical_claimed:
                    await record_correlation_decision(
                        self._pool,
                        tenant_id=tenant_id,
                        alert_id=uuid.UUID(alert_id),
                        observation_key=component.observation_keys[0] if component.observation_keys else "rebuild",
                        lane="rebuild",
                        mode=settings.streaming_correlation_mode,
                        decision="new_component",
                        tier=None,
                        candidates=[],
                        winner=None,
                        reason_code="rebuild_component_created",
                        event_time_source="rebuild",
                        normalizer_version=settings.normalizer_version,
                        catalog_version="",
                        evidence_fingerprint=fingerprint,
                        worker_id=settings.owner,
                        budget_truncated=False,
                        candidate_count=0,
                        candidate_cap=0,
                        winner_margin=component.score,
                        override_reason=None,
                        campaign_key=str(payload.get("campaign_key") or ""),
                        case_theme=str(payload.get("campaign_theme") or ""),
                        rebuild_job_id=job_id,
                    )
                try:
                    response = await client.create_from_correlation(payload)
                    case_id = str(response.get("id") or "")
                    if not case_id:
                        raise CaseClientError("response missing case id")
                    await self._link_case(
                        tenant_id,
                        case_id=case_id,
                        canonical=[uuid.UUID(value) for value in canonical_claimed],
                        deduplicated=[],
                        rebuild_derived=False,
                    )
                    touched_case_ids.add(uuid.UUID(case_id))
                    attached.update(canonical_claimed)
                    result.cases_created += 1 if response.get("created") else 0
                    result.cases_reused += 1 if response.get("created") is False else 0
                except (CaseClientError, ValueError) as exc:
                    logger.warning("engine.rebuild_component_failed", tenant=str(tenant_id), error=str(exc))
                    failed_ids.update(canonical_claimed)
                    result.errors += 1

            processed_alert_ids = list(attached)
            for observed in observations:
                for alert_id in observed.alert_ids:
                    if (
                        str(alert_id) in claimed_set
                        and str(alert_id) not in processed_alert_ids
                        and str(alert_id) not in failed_ids
                    ):
                        processed_alert_ids.append(str(alert_id))

            for alert_id in processed_alert_ids:
                if alert_id not in attached and alert_id not in failed_ids:
                    no_case_reasons.setdefault(
                        alert_id,
                        "below_min_case_alerts" if alert_id in component_alert_ids else "no_correlated_component",
                    )

            for reason in sorted(set(no_case_reasons.values())):
                reason_alert_ids = [
                    uuid.UUID(alert_id)
                    for alert_id, item_reason in no_case_reasons.items()
                    if item_reason == reason
                ]
                if reason_alert_ids:
                    await self._mark(tenant_id, reason_alert_ids, "no_case", reason=reason)

            for case_id in touched_case_ids:
                try:
                    await self._reconcile_observation_membership(tenant_id, case_id)
                    await rebuild_case_entity_projection(self._pool, tenant_id, case_id)
                except Exception as exc:  # noqa: BLE001 — projection is retried by the case queue
                    logger.warning(
                        "engine.rebuild_deferred_projection_failed",
                        tenant=str(tenant_id),
                        case_id=str(case_id),
                        error=str(exc)[:200],
                    )

            if failed_ids:
                await safe_execute(
                    self._pool,
                    """
                    UPDATE correlation_rebuild_items
                       SET state='failed', processed_at=now(),
                           outcome='failed', last_error='case API unavailable during rebuild'
                     WHERE job_id=$1 AND tenant_id=$2
                       AND alert_id=ANY($3::uuid[])
                    """,
                    job_id,
                    tenant_id,
                    [uuid.UUID(value) for value in failed_ids],
                    operation_name="mark_rebuild_items_failed",
                )

            await safe_execute(
                self._pool,
                """
                UPDATE correlation_rebuild_items items
                   SET state='processed', processed_at=now(),
                       outcome=CASE
                           WHEN a.case_id IS NOT NULL THEN 'cased'
                           WHEN a.correlation_state='no_case' THEN 'no_case'
                           ELSE 'processed'
                       END,
                       case_id=a.case_id,
                       last_error=NULL
                  FROM alerts a
                 WHERE a.tenant_id=$2
                   AND a.id=items.alert_id
                   AND items.job_id=$1 AND items.tenant_id=$2
                   AND items.alert_id=ANY($3::uuid[])
                """,
                job_id,
                tenant_id,
                [uuid.UUID(value) for value in processed_alert_ids],
                operation_name="mark_rebuild_items_processed",
            )
            await safe_execute(
                self._pool,
                """
                UPDATE correlation_rebuild_jobs jobs
                   SET processed_items=jobs.processed_items + $3,
                       cased_items=jobs.cased_items + $4,
                       no_case_items=jobs.no_case_items + $8,
                       failed_items=jobs.failed_items + $5,
                       cases_created=jobs.cases_created + $6,
                       cases_reused=jobs.cases_reused + $7,
                       total_items=GREATEST(jobs.total_items, items.total),
                       progress_percent=CASE
                           WHEN GREATEST(jobs.total_items, items.total)=0 THEN 95
                           ELSE LEAST(95, 45 + ((jobs.processed_items + $3 + jobs.failed_items + $5) * 50 / GREATEST(jobs.total_items, items.total)))
                       END,
                       phase='building', phase_processed=jobs.phase_processed + $3,
                       current_batch=jobs.current_batch + 1,
                       updated_at=now()
                  FROM (
                      SELECT count(*)::int AS total
                        FROM correlation_rebuild_items
                       WHERE job_id=$1 AND tenant_id=$2
                  ) items
                 WHERE jobs.id=$1 AND jobs.tenant_id=$2
                """,
                job_id,
                tenant_id,
                len(processed_alert_ids),
                len(attached),
                len(failed_ids),
                int(result.cases_created),
                int(result.cases_reused),
                len(no_case_reasons),
                operation_name="update_rebuild_progress",
            )
            logger.info(
                "correlation.rebuild_batch_complete",
                tenant=str(tenant_id),
                job_id=str(job_id),
                claimed=len(claimed_items),
                processed=len(processed_alert_ids),
                failed=len(failed_ids),
                cases_created=result.cases_created,
                cases_reused=result.cases_reused,
                duration_ms=round((time.perf_counter() - batch_started) * 1000, 1),
            )
        finally:
            if owns_client:
                await client.__aexit__(None, None, None)

        return True, attached

    # ── main entry point ──────────────────────────────────────────────────
    async def run_once(self, tenant_id: uuid.UUID | str) -> CycleResult:
        tid = tenant_id if isinstance(tenant_id, uuid.UUID) else uuid.UUID(str(tenant_id))
        async with tenant_db_scope(tid):
            return await self._run_once(tid)

    async def _run_once(self, tid: uuid.UUID) -> CycleResult:
        result = CycleResult(tenant_id=str(tid))

        rebuild_handled, _rebuild_attached = await self._run_rebuild_lane(
            tid,
            client=None,
            result=result,
        )
        if rebuild_handled:
            return result

        result.stale_claims_released = await self._reconcile_stale_claims(tid)
        try:
            await self._drain_case_entity_rebuild_queue(tid)
        except Exception as exc:  # noqa: BLE001 — queue rows remain available for retry
            logger.warning("engine.case_entity_rebuild_queue_start_failed", tenant=str(tid), error=str(exc))
        claimed = await self._claim(tid, settings.max_alerts_per_cycle)
        result.claimed = len(claimed)

        context = await self._load_context(tid)
        result.context = len(context)
        try:
            backfilled = await self._backfill_missing_observations(
                tid,
                limit=settings.reassessment_max_alerts_per_cycle,
            )
            if backfilled:
                result.notes.append(f"observation_backfilled={backfilled}")
            version_scheduled = await schedule_version_reassessments(
                self._pool,
                tid,
                normalizer_version=settings.normalizer_version,
                max_candidates=settings.reassessment_max_alerts_per_cycle,
                triage_grace_seconds=settings.triage_grace_seconds,
            )
            if version_scheduled:
                result.notes.append(
                    f"version_reassessment_scheduled={version_scheduled}"
                )
        except Exception as exc:  # noqa: BLE001 — keep the cycle/reconciliation resumable
            logger.warning(
                "engine.observation_backfill_or_version_schedule_failed",
                tenant=str(tid),
                error=str(exc),
            )
        if not context:
            client = self._client
            owns_client = False
            if client is None:
                client = CaseClient()
                await client.__aenter__()
                owns_client = True
            try:
                await self._run_reassessment_lane(tid, client=client, result=result)
            finally:
                if owns_client:
                    await client.__aexit__(None, None, None)
            return result

        by_alert: dict[str, Mapping[str, Any]] = {str(row["id"]): row for row in context}
        overrides = await self._load_role_overrides(tid)
        mitre_technique_roles, mitre_tactic_roles = await self._load_mitre_role_maps()

        # Pass 1: measure tenant frequency. Pass 2: extract with that baseline.
        first_pass = await self._extract_all(tid, context)
        freq = count_keys(first_pass.values())
        # The window size matters: a tenant-wide domain can be on every alert
        # here and still sit below the 30-day absolute threshold.
        common = common_values(freq, total_alerts=len(context))
        extracted = await self._extract_all(tid, context, freq=freq, common=common, audit=True)
        result.notes.append(f"freq_values={len(freq)} common={len(common)}")
        candidate_diagnostics: dict[str, Any] = {
            "mode": str(settings.neo4j_candidate_mode).strip().lower(),
            "local_pairs": 0,
            "neo4j_pairs": 0,
            "accepted_graph_paths": 0,
            "rejected_graph_paths": 0,
            "redundant_graph_pairs": 0,
            "truncated": False,
            "fallback": False,
            "fallback_reason": None,
            "sample_rejections": [],
        }

        def publish_report(
            observations: Sequence[Observation] = (),
            pairs: Sequence[PairScore] = (),
        ) -> dict[str, Any]:
            """Publish (and cache) the ambient report, also on early returns.

            Called twice: once as soon as the ambient set is known, so a cycle
            that ends before scoring still answers "which keys were wallpaper?",
            and again with the scored pairs so the vetoed-pair list is complete.
            """

            ambient_report = build_ambient_report(
                tenant_id=str(tid),
                freq=freq,
                ambient=common,
                observations=list(observations),
                pairs=list(pairs),
                total_alerts=len(context),
                theta=settings.theta,
            )
            ambient_report["candidate_discovery"] = dict(candidate_diagnostics)
            report = remember(ambient_report)
            result.diagnostics = report
            return report

        publish_report()

        await store_frequency(self._pool, tid, freq)

        projected_observations = await asyncio.to_thread(
            self._observations,
            context,
            extracted,
            overrides,
            mitre_technique_roles,
            mitre_tactic_roles,
        )
        observations = await asyncio.to_thread(group_observations, projected_observations)
        result.observations = len(observations)
        if not observations:
            await self._mark(
                tid,
                claimed,
                "deferred",
                reason="deferred_extraction_empty",
            )
            publish_report()
            return result

        try:
            await self._persist_observations(tid, observations)
        except Exception as exc:  # noqa: BLE001 — audit table best-effort
            logger.warning("engine.observation_persist_failed", tenant=result.tenant_id, error=str(exc))

        scheduled = 0
        claimed_ids = {str(value) for value in claimed}
        for observation in observations:
            if not claimed_ids.intersection(observation.alert_ids):
                continue
            scheduled += await schedule_reassessments(
                self._pool,
                tid,
                observation,
                normalizer_version=settings.normalizer_version,
                max_candidates=settings.reassessment_max_historical_candidates,
                triage_grace_seconds=settings.triage_grace_seconds,
            )
        result.notes.append(f"reassessment_scheduled={scheduled}")

        try:
            reconciled_losers = await self._reconcile_hidden_losers(tid)
            result.hidden_losers_reconciled = reconciled_losers
            if reconciled_losers:
                logger.info(
                    "engine.hidden_losers_reconciled",
                    tenant=str(tid),
                    loser_count=reconciled_losers,
                )
        except Exception as exc:  # noqa: BLE001 — never block case creation
            logger.warning("engine.hidden_loser_reconcile_failed", error=str(exc))

        projected_keys: list[str] = []
        if self._graph is not None and self._graph.enabled:
            for observation in observations:
                if await self._graph.upsert_observation(str(tid), observation):
                    projected_keys.append(observation.key)

        graph = await asyncio.to_thread(
            TenantGraph,
            observations,
            hub_host_absolute=settings.local_hub_absolute,
            hub_host_ratio=settings.local_hub_ratio,
            hub_host_min_observations=settings.local_hub_min_observations,
        )
        local_candidate_pairs = await asyncio.to_thread(graph.candidate_pairs)
        pairs = await asyncio.to_thread(
            score_matrix,
            observations,
            graph=graph,
            candidate_pairs=local_candidate_pairs,
        )
        result.candidate_pairs_local = len(local_candidate_pairs)
        candidate_diagnostics["local_pairs"] = len(local_candidate_pairs)

        mode = str(settings.neo4j_candidate_mode).strip().lower()
        if mode not in {"off", "shadow", "enforce"}:
            result.notes.append(f"invalid_neo4j_candidate_mode:{mode}")
            mode = "off"
        result.candidate_mode = mode
        candidate_diagnostics["mode"] = mode

        candidate_set = CandidateSet.empty()
        if mode != "off":
            if self._graph is None or not self._graph.enabled:
                candidate_set = CandidateSet.empty(fallback_reason="graph_unavailable")
            elif not projected_keys:
                candidate_set = CandidateSet.empty(fallback_reason="projection_unavailable")
            else:
                candidate_set = await self._graph.discover_candidates(
                    str(tid),
                    projected_keys,
                    include_cross_cycle_pivots=settings.neo4j_cross_cycle_enabled,
                )

            local_pair_map = {
                tuple(sorted((pair.left, pair.right))): pair
                for pair in pairs
            }
            validation = validate_neo4j_paths(
                candidate_set,
                {observation.key: observation for observation in observations},
                local_pair_map,
                normalizer_version=settings.normalizer_version,
                allow_cross_cycle=settings.neo4j_cross_cycle_enabled,
                max_path_span_seconds=settings.neo4j_candidate_max_path_span_seconds,
            )
            result.candidate_pairs_neo4j = len(candidate_set.pairs)
            result.neo4j_paths_accepted = len(validation.accepted_pairs)
            result.neo4j_paths_rejected = len(validation.rejected)
            result.neo4j_candidate_truncated = candidate_set.truncated
            result.neo4j_candidate_fallback = candidate_set.fallback_reason is not None
            candidate_diagnostics.update({
                "neo4j_pairs": len(candidate_set.pairs),
                "accepted_graph_paths": len(validation.accepted_pairs),
                "rejected_graph_paths": len(validation.rejected),
                "redundant_graph_pairs": len(validation.redundant_pairs),
                "truncated": candidate_set.truncated,
                "fallback": candidate_set.fallback_reason is not None,
                "fallback_reason": candidate_set.fallback_reason,
                "sample_rejections": [
                    {"pair": list(pair), "reason": reason}
                    for pair, reason in validation.rejected[:20]
                ],
            })
            if mode == "enforce" and validation.accepted_pairs:
                pairs = await asyncio.to_thread(
                    score_matrix,
                    observations,
                    graph=graph,
                    candidate_pairs=local_candidate_pairs,
                    external_l3_pairs=validation.accepted_pairs,
                )

        components = await asyncio.to_thread(
            connected_components,
            observations,
            pairs,
            theta=settings.theta,
        )
        result.components = len(components)

        # What the ambient rules decided this cycle. Cheap (pure over data we
        # already have) and the only way to answer "why were these two alerts not
        # merged?" without re-running the engine by hand.
        report = publish_report(observations, pairs)
        if report["ambient_key_count"] or report["vetoed_pair_count"]:
            logger.info(
                "engine.ambient_report",
                tenant=result.tenant_id,
                ambient_keys=report["ambient_key_count"],
                vetoed_pairs=report["vetoed_pair_count"],
            )

        by_observation = {o.key: o for o in observations}
        claimed_set = {str(a) for a in claimed}

        client = self._client
        owns_client = False
        if client is None:
            client = CaseClient()
            await client.__aenter__()
            owns_client = True

        preserve_case_ids: list[str] = []
        active_case_outcome: LaneOutcome = LaneOutcome()
        reassessment_outcome: LaneOutcome = LaneOutcome()
        try:
            active_case_outcome = await self._run_active_case_lane(
                tid,
                observations,
                client=client,
                claimed_set=claimed_set,
                by_alert=by_alert,
                result=result,
            )
            reassessment_outcome = await self._run_reassessment_lane(
                tid, client=client, result=result
            )
            handled_attached = (
                set(active_case_outcome.attached_alert_ids)
                | set(reassessment_outcome.attached_alert_ids)
                | set(active_case_outcome.blocked_alert_ids)
                | set(reassessment_outcome.blocked_alert_ids)
            )

            # A soft-dedup winner can be the canonical representative for losers
            # that sit in *different* components (the winner's own rule forms a
            # different observation than the loser's rule). Without explicit
            # ownership the same alert would be written into two case rows.
            # Direct membership wins; otherwise the highest-scoring component
            # keeps the winner and the others are re-evaluated without it.
            planned: list[tuple[Component, list[Observation], list[str], list[str]]] = []
            for component in components:
                members = [by_observation[k] for k in component.observation_keys if k in by_observation]
                canonical, deduplicated = self._canonicalise(component, by_alert)
                canonical = [
                    alert_id
                    for alert_id in canonical
                    if alert_id not in handled_attached
                ]
                canonical = exclude_blocked_alerts(canonical, frozenset(handled_attached))
                deduplicated = exclude_blocked_alerts(deduplicated, frozenset(handled_attached))
                if canonical or deduplicated:
                    planned.append((component, members, canonical, deduplicated))

            # Components arrive sorted by score, so first-come wins by strength.
            # Preference for "direct membership" was tried and is wrong on
            # heavily-deduplicated corpora: a canonical alert often sits alone
            # in a weak cluster *and* represents the losers of a strong one, and
            # pinning it to the weak cluster prevents the real campaign from
            # forming.
            owner: dict[str, int] = {}
            for index, (_component, _members, canonical, _dedup) in enumerate(planned):
                for alert_id in canonical:
                    owner.setdefault(alert_id, index)

            for index, (component, members, canonical, deduplicated) in enumerate(planned):
                canonical = [a for a in canonical if owner.get(a) == index]

                # Only alerts this cycle claimed may be turned into a case; the
                # rest are context that already belongs to another cycle/case.
                canonical_claimed = [a for a in canonical if a in claimed_set]
                evidence_alert_count = len(
                    {
                        alert_id
                        for member in members
                        for alert_id in member.alert_ids
                    }
                )
                skip_reason = case_skip_reason(
                    canonical=canonical,
                    claimed=canonical_claimed,
                    members=members,
                    min_alerts=settings.min_case_alerts,
                    evidence_alert_count=evidence_alert_count,
                    hostless_ip_min_evidence_alerts=settings.hostless_ip_min_evidence_alerts,
                )
                if skip_reason is not None:
                    result.notes.append(f"skip_{skip_reason}:{component.score}")
                    if skip_reason == "already_owned":
                        # This alert/component belongs to an existing Case already.
                        # Do not convert it to no_case or reopen claim ownership.
                        continue
                    result.skipped_no_case += len(component.alert_ids)
                    # Below-min evidence is often split across cycles or waiting
                    # for a later occurrence. It is recoverable, not terminal.
                    owned = [
                        uuid.UUID(a)
                        for a in component.alert_ids
                        if a in claimed_set
                    ]
                    if skip_reason == "below_min_case_alerts":
                        await self._mark(
                            tid,
                            owned,
                            "deferred",
                            reason="below_min_case_alerts",
                        )
                    else:
                        await self._mark(
                            tid,
                            owned,
                            "no_case",
                            reason=skip_reason,
                        )
                    continue

                attack_chain_hint = detect_attack_chain_campaign(component, members)
                if attack_chain_hint:
                    result.notes.append(
                        "attack_chain_component"
                        f"|rules={attack_chain_hint['rule_count']}"
                        f"|techniques={attack_chain_hint['technique_count']}"
                        f"|span={attack_chain_hint['event_span_seconds']}"
                    )
                payload = self._build_payload(
                    tenant_id=tid,
                    component=component,
                    members=members,
                    canonical=canonical,
                    by_alert=by_alert,
                    attack_chain_hint=attack_chain_hint,
                )
                try:
                    await asyncio.sleep(0)
                    response = await client.create_from_correlation(payload)
                    case_id = str(response.get("id") or "")
                    if response.get("created") is False:
                        result.cases_reused += 1
                    else:
                        result.cases_created += 1
                    if not case_id:
                        raise CaseClientError("response missing case id")
                    await self._link_case(
                        tid,
                        case_id=case_id,
                        canonical=[uuid.UUID(a) for a in canonical],
                        deduplicated=[uuid.UUID(a) for a in deduplicated],
                    )
                    preserve_case_ids.append(case_id)
                    result.alerts_linked += len(canonical)
                    result.alerts_deduplicated += len(deduplicated)
                except (CaseClientError, ValueError) as exc:
                    logger.warning(
                        "engine.case_create_failed",
                        tenant=result.tenant_id,
                        campaign_key=payload.get("campaign_key"),
                        error=str(exc),
                    )
                    result.errors += 1
                    await self._mark(tid, [uuid.UUID(a) for a in canonical], "error")

            unclaimed_misses = [
                uuid.UUID(a)
                for a in claimed_set
                if a not in handled_attached
                and a not in owner
                and not any(a in c.alert_ids for c in components)
            ]
            await self._mark(tid, unclaimed_misses, "no_case")
            cleaned_cases = await self._cleanup_invalid_correlation_cases(
                tid,
                preserve_case_ids=preserve_case_ids,
            )
            result.invalid_cases_deleted = cleaned_cases
            if cleaned_cases:
                logger.info(
                    "engine.invalid_cases_deleted",
                    tenant=str(tid),
                    case_count=cleaned_cases,
                )
        finally:
            if owns_client:
                await client.__aexit__(None, None, None)

        # Runs after case creation on purpose: these alerts already belong to a
        # case, so they must not join this cycle's components or start a new
        # campaign — they only need their evidence back in the ledger.
        try:
            repaired_alerts = await self._repair_case_coverage(tid, freq=freq, common=common)
            if repaired_alerts:
                result.coverage_alerts_repaired = repaired_alerts
                logger.info(
                    "engine.case_coverage_repaired",
                    tenant=str(tid),
                    alert_count=repaired_alerts,
                )
        except Exception as exc:  # noqa: BLE001 — never fail a cycle over a repair
            logger.warning("engine.case_coverage_repair_failed", error=str(exc))

        try:
            entity_rebuilds = await self._drain_case_entity_rebuild_queue(tid)
            if entity_rebuilds:
                logger.info(
                    "engine.case_entity_rebuilt",
                    tenant=str(tid),
                    case_count=entity_rebuilds,
                )
        except Exception as exc:  # noqa: BLE001 — queue rows remain available for retry
            logger.warning("engine.case_entity_rebuild_queue_failed", tenant=str(tid), error=str(exc))

        # Aggregate skip_* notes to keep logs compact (e.g., "skip_already_owned:20" repeated 50x)
        skipped_by_reason: dict[str, int] = {}
        non_skip_notes: list[str] = []
        for note in result.notes:
            if note.startswith("skip_"):
                # Parse "skip_already_owned:123" → ("skip_already_owned", 123)
                parts = note.rsplit(":", 1)
                if len(parts) == 2:
                    reason, score_str = parts
                    try:
                        int(score_str)
                        skipped_by_reason[reason] = skipped_by_reason.get(reason, 0) + 1
                    except ValueError:
                        non_skip_notes.append(note)
                else:
                    non_skip_notes.append(note)
            else:
                non_skip_notes.append(note)

        # Rebuild notes: non-skip first, then aggregated skip summary
        result.notes = non_skip_notes
        if skipped_by_reason:
            skip_summary = "; ".join(
                f"{reason}={count}" for reason, count in sorted(skipped_by_reason.items())
            )
            result.notes.append(f"skipped_components: {skip_summary}")

        result.skip_counts = dict(skipped_by_reason)
        if skipped_by_reason:
            logger.info(
                "engine.case_creation_skipped",
                tenant=result.tenant_id,
                skip_counts=dict(sorted(skipped_by_reason.items())),
                skipped_alerts=result.skipped_no_case,
            )
        logger.info("engine.cycle_complete", **result.as_dict())
        return result


MAX_ENTITY_MATCH_VALUE_CHARS = 512
_ENTITY_MATCH_HASH_CHARS = 12


def _bound_entity_match_value(value: str) -> str:
    clean = " ".join(str(value).split()).strip()
    if len(clean) <= MAX_ENTITY_MATCH_VALUE_CHARS:
        return clean
    tail = f"|#{hashlib.sha256(clean.encode('utf-8')).hexdigest()[:_ENTITY_MATCH_HASH_CHARS]}"
    head = clean[: MAX_ENTITY_MATCH_VALUE_CHARS - len(tail)].rstrip()
    return f"{head}{tail}"


def _entity_matches(members: Sequence[Observation]) -> list[dict[str, str]]:
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, str]] = []
    for observation in members:
        for key in observation.keys:
            if key.weight < 2:
                continue
            token = (key.kind, key.value)
            if token in seen:
                continue
            seen.add(token)
            bounded_value = _bound_entity_match_value(key.value)
            if bounded_value:
                out.append({"kind": key.kind, "value": bounded_value})
            if len(out) >= 50:
                return out
    return out


__all__ = ["CorrelationEngine", "CycleResult"]
