"""Pure correlation scoring contract vendored into standalone services.

This module deliberately has no database, HTTP, Neo4j or service imports.
"""

from __future__ import annotations

import ipaddress

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import AbstractSet, Literal

THETA = 3
L1_CAP = 18
AMBIENT_KINDS = frozenset(
    {
        "host",
        "user",
        "domain",
        "user_agent",
        "signature",
        "email_address",
        "email_subject",
        "service",
        "registry_value",
        "cloud_resource",
        "certificate",
    }
)
AMBIENT_WEIGHT = 1
SYSTEM_SIDS: frozenset[str] = frozenset(
    {
        "s-1-0-0",
        "s-1-5-7",
        "s-1-5-18",
        "s-1-5-19",
        "s-1-5-20",
    }
)
AMBIENT_USER_IDENTITIES: frozenset[str] = frozenset(
    {
        "administrator",
        "admin",
        "root",
        "system",
        "local system",
        "local service",
        "network service",
        "localsystem",
        "localservice",
        "networkservice",
        "anonymous",
        "guest",
    }
)
HUB_HOST_ABSOLUTE = 50
HUB_HOST_RATIO = 0.25
HUB_HOST_MIN_OBSERVATIONS = 20
class EvidenceFamily(StrEnum):
    ASSET = "asset"
    IDENTITY = "identity"
    PROCESS = "process"
    NETWORK = "network"
    TECHNIQUE = "technique"


@dataclass(frozen=True)
class EvidenceFamilyResult:
    family_weights: Mapping[EvidenceFamily, int]
    ambient_tokens: tuple[str, ...]
    supporting_tokens: tuple[str, ...]
    unresolved_tokens: tuple[str, ...]

    @property
    def positive_family_count(self) -> int:
        return sum(1 for weight in self.family_weights.values() if weight > 0)

    @property
    def positive_families(self) -> tuple[EvidenceFamily, ...]:
        return tuple(
            family
            for family in EvidenceFamily
            if self.family_weights.get(family, 0) > 0
        )


_PHASE_ORDER = {
    "reconnaissance": 0,
    "recon": 0,
    "delivery": 1,
    "exploitation": 2,
    "exploit": 2,
    "installation": 3,
    "execution": 4,
    "persistence": 5,
    "privilege-escalation": 6,
    "privilege escalation": 6,
    "defense-evasion": 7,
    "defense evasion": 7,
    "credential-access": 8,
    "credential access": 8,
    "discovery": 9,
    "lateral-movement": 10,
    "lateral movement": 10,
    "collection": 11,
    "command-and-control": 12,
    "command and control": 12,
    "exfiltration": 13,
    "impact": 14,
    "actions-on-objective": 14,
}


@dataclass(frozen=True)
class PureObservation:
    key: str
    alert_ids: tuple[str, ...] = ()
    tokens: frozenset[str] = frozenset()
    token_weights: Mapping[str, int] = field(default_factory=dict)
    role: str = "general:intrusion"
    stories: tuple[str, ...] = ()
    kill_chain: tuple[str, ...] = ()
    techniques: tuple[str, ...] = ()
    time_quality_ok: bool = False
    first_seen: datetime | None = None
    last_seen: datetime | None = None


@dataclass(frozen=True)
class PairScore:
    left: str
    right: str
    l1: int
    l2: int
    l3: int
    shared: tuple[str, ...] = ()
    veto: str | None = None
    vetoed_by: tuple[str, ...] = ()

    @property
    def total(self) -> int:
        return 0 if self.veto else min(self.l1, L1_CAP) + self.l2 + self.l3

    @property
    def passes(self) -> bool:
        return self.total >= THETA


class TenantGraph:
    def __init__(
        self,
        observations: Iterable[PureObservation] = (),
        *,
        hub_host_absolute: int = HUB_HOST_ABSOLUTE,
        hub_host_ratio: float = HUB_HOST_RATIO,
        hub_host_min_observations: int = HUB_HOST_MIN_OBSERVATIONS,
    ) -> None:
        self._tokens: dict[str, frozenset[str]] = {}
        self._index: dict[str, set[str]] = defaultdict(set)
        self._path_tokens: dict[str, frozenset[str]] = {}
        self._path_index: dict[str, set[str]] = defaultdict(set)
        self._hub_host_absolute = max(1, int(hub_host_absolute))
        self._hub_host_ratio = min(1.0, max(0.0, float(hub_host_ratio)))
        self._hub_host_min_observations = max(2, int(hub_host_min_observations))
        for observation in observations:
            self.add(observation)

    def add(self, observation: PureObservation) -> None:
        self._tokens[observation.key] = observation.tokens
        for token in observation.tokens:
            self._index[token].add(observation.key)
        path_tokens = frozenset(
            token
            for token in observation.tokens
            if not is_ambient_token(token, observation.token_weights.get(token, 0))
        )
        self._path_tokens[observation.key] = path_tokens
        for token in path_tokens:
            self._path_index[token].add(observation.key)

    def tokens(self, key: str) -> frozenset[str]:
        return self._tokens.get(key, frozenset())

    def has_three_hop_path(self, left: str, right: str) -> bool:
        candidates: set[str] = set()
        left_path = self._path_tokens.get(left, frozenset())
        right_path = self._path_tokens.get(right, frozenset())
        for token in left_path | right_path:
            candidates |= self._path_index.get(token, set())
        candidates.discard(left)
        candidates.discard(right)
        for middle in candidates:
            middle_path = self._path_tokens.get(middle, frozenset())
            common_left = left_path & middle_path
            common_right = right_path & middle_path
            if common_left and common_right:
                if (common_left - common_right) or (common_right - common_left):
                    return True
        return False

    def is_hub_host_token(self, token: str) -> bool:
        kind, _, _ = token.partition(":")
        if kind != "host":
            return False
        observation_count = len(self._tokens)
        if observation_count < self._hub_host_min_observations:
            return False
        degree = len(self._index.get(token, ()))
        ratio_floor = observation_count * self._hub_host_ratio
        return degree >= self._hub_host_absolute and degree >= ratio_floor

    def hub_host_only_tokens(self, left: str, right: str) -> tuple[str, ...]:
        shared = self.tokens(left) & self.tokens(right)
        if not shared or any(alias_group(token)[0] != "host" for token in shared):
            return ()
        return tuple(sorted(token for token in shared if self.is_hub_host_token(token)))


def normalize_account_identity(value: str) -> str:
    text = str(value or "").strip().strip("\"'").casefold()
    text = text.strip()
    if "\\" in text:
        text = text.rsplit("\\", 1)[-1]
    if "@" in text:
        text = text.split("@", 1)[0]
    return " ".join(text.split())


def account_evidence_state(value: str) -> Literal["ambient", "machine", "ordinary"]:
    normalized = normalize_account_identity(value)
    if normalized in SYSTEM_SIDS:
        return "ambient"
    if normalized in AMBIENT_USER_IDENTITIES:
        return "ambient"
    if normalized.endswith("$"):
        return "machine"
    return "ordinary"


def is_ambient_account(value: str) -> bool:
    return account_evidence_state(value) == "ambient"


def alias_group(token: str) -> tuple[str, str]:
    kind, _, value = token.partition(":")
    lowered = value.strip().lower()
    if kind in {"host", "domain"}:
        return ("host", lowered.split(".", 1)[0])
    if kind == "user":
        return ("user", normalize_account_identity(value))
    return (kind, lowered)


def is_ambient_token(token: str, weight: int) -> bool:
    if weight > AMBIENT_WEIGHT:
        return False
    kind, _, value = token.partition(":")
    if kind == "user":
        return is_ambient_account(value)
    return kind in AMBIENT_KINDS


def classify_evidence_families(
    shared_tokens: Sequence[str],
    *,
    token_weights: Mapping[str, int] | None = None,
    resolved_asset_tokens: AbstractSet[str] = frozenset(),
) -> EvidenceFamilyResult:
    weights = dict(token_weights or {})
    family_weights: dict[EvidenceFamily, int] = {
        family: 0 for family in EvidenceFamily
    }
    ambient_tokens: list[str] = []
    supporting_tokens: list[str] = []
    unresolved_tokens: list[str] = []

    resolved = frozenset(str(token) for token in resolved_asset_tokens)

    for token in dict.fromkeys(str(item) for item in shared_tokens):
        kind, _, value = token.partition(":")
        weight = max(0, int(weights.get(token, 1)))

        if kind in {"host", "domain"}:
            if is_ambient_token(token, weight):
                ambient_tokens.append(token)
            else:
                family_weights[EvidenceFamily.ASSET] = max(
                    family_weights[EvidenceFamily.ASSET],
                    weight,
                )
                supporting_tokens.append(token)
        elif kind == "user":
            if is_ambient_account(value):
                ambient_tokens.append(token)
            else:
                family_weights[EvidenceFamily.IDENTITY] = max(
                    family_weights[EvidenceFamily.IDENTITY],
                    weight,
                )
                supporting_tokens.append(token)
        elif kind in {"process_guid", "hash", "file", "registry", "registry_key", "command"}:
            strong_weight = max(weight, 2)
            family_weights[EvidenceFamily.PROCESS] = max(
                family_weights[EvidenceFamily.PROCESS],
                strong_weight,
            )
            supporting_tokens.append(token)
        elif kind in {"process", "process_name"}:
            family_weights[EvidenceFamily.PROCESS] = max(
                family_weights[EvidenceFamily.PROCESS],
                max(weight, 1),
            )
            supporting_tokens.append(token)
        elif kind in {"url", "ip", "src_ip", "dst_ip", "ips"}:
            if kind != "url":
                try:
                    address = ipaddress.ip_address(value.strip("[]"))
                except ValueError:
                    unresolved_tokens.append(token)
                    continue
                private_networks = (
                    ipaddress.ip_network("10.0.0.0/8"),
                    ipaddress.ip_network("172.16.0.0/12"),
                    ipaddress.ip_network("192.168.0.0/16"),
                    ipaddress.ip_network("127.0.0.0/8"),
                    ipaddress.ip_network("169.254.0.0/16"),
                    ipaddress.ip_network("fc00::/7"),
                    ipaddress.ip_network("fe80::/10"),
                )
                if address.version == 6 or address.version == 4:
                    is_unresolved_private = any(address in network for network in private_networks if network.version == address.version)
                else:
                    is_unresolved_private = False
                if is_unresolved_private:
                    if not resolved:
                        unresolved_tokens.append(token)
                        continue
            family_weights[EvidenceFamily.NETWORK] = max(
                family_weights[EvidenceFamily.NETWORK],
                max(weight, 1),
            )
            supporting_tokens.append(token)
        elif kind in {"technique", "tactic", "kill_chain", "mitre"}:
            family_weights[EvidenceFamily.TECHNIQUE] = max(
                family_weights[EvidenceFamily.TECHNIQUE],
                max(weight, 1),
            )
            supporting_tokens.append(token)

    return EvidenceFamilyResult(
        family_weights=family_weights,
        ambient_tokens=tuple(sorted(set(ambient_tokens))),
        supporting_tokens=tuple(sorted(set(supporting_tokens))),
        unresolved_tokens=tuple(sorted(set(unresolved_tokens))),
    )


def roles_conflict(role_a: str | None, role_b: str | None) -> bool:
    if not role_a or not role_b:
        return False
    if role_a.startswith("c2:") and role_b.startswith("c2:"):
        return role_a != role_b
    return False


def _phase_rank(observation: PureObservation) -> int | None:
    ranks = [
        _PHASE_ORDER[phase]
        for raw_phase in observation.kill_chain
        if (phase := str(raw_phase).strip().lower()) in _PHASE_ORDER
    ]
    return min(ranks) if ranks else None


def _l2(left: PureObservation, right: PureObservation, l1: int) -> int:
    if l1 < 2:
        return 0
    if set(left.stories) & set(right.stories):
        return 1
    rank_left = _phase_rank(left)
    rank_right = _phase_rank(right)
    if (
        rank_left is not None
        and rank_right is not None
        and rank_left != rank_right
        and left.first_seen is not None
        and right.first_seen is not None
    ):
        if rank_left < rank_right:
            return 1 if left.first_seen <= right.first_seen else 0
        return 1 if right.first_seen <= left.first_seen else 0
    return 0


def score_pair(
    left: PureObservation,
    right: PureObservation,
    *,
    graph: TenantGraph | None = None,
    resolved_asset_tokens: AbstractSet[str] = frozenset(),
) -> PairScore:
    shared = left.tokens & right.tokens
    weights = dict(left.token_weights)
    for token, weight in right.token_weights.items():
        if weight > weights.get(token, 0):
            weights[token] = weight

    groups: dict[tuple[str, str], int] = {}
    ambient: dict[tuple[str, str], bool] = {}
    for token in shared:
        weight = weights.get(token, 0)
        group = alias_group(token)
        is_ambient = is_ambient_token(token, weight)
        if group not in groups:
            groups[group] = weight
            ambient[group] = is_ambient
        else:
            groups[group] = max(groups[group], weight)
            ambient[group] = ambient[group] and is_ambient

    l1 = min(
        sum(weight for group, weight in groups.items() if not ambient[group]),
        L1_CAP,
    )

    veto = None
    vetoed_by: tuple[str, ...] = ()
    if roles_conflict(left.role, right.role):
        veto = f"distinct_c2_framework:{left.role}|{right.role}"
    elif groups and not any(not flag for flag in ambient.values()):
        vetoed_by = tuple(sorted(token for token in shared if is_ambient_token(token, weights.get(token, 0))))
        veto = "ambient_keys_only:" + ",".join(vetoed_by)
    elif graph is not None:
        hub_tokens = graph.hub_host_only_tokens(left.key, right.key)
        if hub_tokens:
            vetoed_by = hub_tokens
            veto = "hub_host_only:" + ",".join(hub_tokens)

    family_result = classify_evidence_families(
        tuple(sorted(shared)),
        token_weights=weights,
        resolved_asset_tokens=resolved_asset_tokens,
    )
    if veto is None and family_result.unresolved_tokens:
        veto = "unresolved_private_ip_only"
        vetoed_by = family_result.unresolved_tokens
    if veto is None:
        ambient_identity_tokens = tuple(
            token
            for token in family_result.ambient_tokens
            if token.startswith("user:")
        )
        if (
            family_result.positive_family_count == 1
            and EvidenceFamily.ASSET in family_result.positive_families
            and ambient_identity_tokens
        ):
            veto = "asset_ambient_identity_only"
            vetoed_by = ambient_identity_tokens

    time_ok = left.time_quality_ok and right.time_quality_ok
    l2 = _l2(left, right, l1) if time_ok else 0
    l3 = 1 if time_ok and l1 >= 2 and graph is not None and graph.has_three_hop_path(left.key, right.key) else 0

    return PairScore(left.key, right.key, l1, l2, l3, tuple(sorted(shared)), veto, vetoed_by)


@dataclass
class Component:
    observation_keys: list[str] = field(default_factory=list)
    alert_ids: list[str] = field(default_factory=list)
    score: int = 0
    pairs: list[PairScore] = field(default_factory=list)


def connected_components(
    observations: Sequence[PureObservation],
    pairs: Iterable[PairScore],
    *,
    theta: int = THETA,
) -> list[Component]:
    by_key = {observation.key: observation for observation in observations}
    parent = {key: key for key in by_key}

    def find(key: str) -> str:
        while parent[key] != key:
            parent[key] = parent[parent[key]]
            key = parent[key]
        return key

    def union(left: str, right: str) -> None:
        left_root = find(left)
        right_root = find(right)
        if left_root != right_root:
            parent[right_root] = left_root

    best: dict[tuple[str, str], PairScore] = {}
    for pair in pairs:
        best[(pair.left, pair.right)] = pair
        if pair.veto or pair.total < theta:
            continue
        union(pair.left, pair.right)

    groups: dict[str, list[str]] = defaultdict(list)
    for key in by_key:
        groups[find(key)].append(key)

    components: list[Component] = []
    for members in groups.values():
        alert_ids: list[str] = []
        for key in members:
            for alert_id in by_key[key].alert_ids:
                if alert_id not in alert_ids:
                    alert_ids.append(alert_id)
        if len(members) < 2 or len(alert_ids) < 2:
            continue
        internal = [
            pair
            for pair in best.values()
            if pair.left in members
            and pair.right in members
            and not pair.veto
            and pair.total >= theta
        ]
        components.append(
            Component(
                observation_keys=sorted(members),
                alert_ids=alert_ids,
                score=max((pair.total for pair in internal), default=0),
                pairs=sorted(internal, key=lambda pair: pair.total, reverse=True),
            )
        )

    components.sort(key=lambda component: (-component.score, -len(component.alert_ids), component.observation_keys[:1]))
    return components


__all__ = [
    "AMBIENT_KINDS",
    "AMBIENT_USER_IDENTITIES",
    "AMBIENT_WEIGHT",
    "EvidenceFamily",
    "EvidenceFamilyResult",
    "SYSTEM_SIDS",
    "account_evidence_state",
    "Component",
    "L1_CAP",
    "PairScore",
    "THETA",
    "TenantGraph",
    "PureObservation",
    "alias_group",
    "classify_evidence_families",
    "connected_components",
    "is_ambient_account",
    "is_ambient_token",
    "normalize_account_identity",
    "roles_conflict",
    "score_pair",
]
