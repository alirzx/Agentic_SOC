"""L1/L2/L3 correlation scoring (doc §4.3) and θ gating.

::

    L1 = Σ weight(shared keys)                        # 0 … 18
    L2 = 1 if (shared story OR kill-chain progression) AND L1 ≥ 2
    L3 = 1 if a real 3-hop graph path exists            AND L1 ≥ 2
    score = L1 + L2 + L3
    θ = 3

Why L3 is *not* "they share a key": a direct shared key is already counted by
L1. If L3 fired on any overlap it would be a constant ``+1`` for every
candidate pair and effectively drop θ to 2 — which can turn noisy tenant data
into almost always-false positives. L3 therefore requires a path
*through a third alert*: A–K1–C–K2–B with ``K1 ≠ K2``. That is genuine
graph evidence that the two observations sit in the same intrusion, not just on
the same host.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace

from app._vendor.correlation_core import (
    PureObservation,
    is_ambient_token,
)
from app._vendor.correlation_core import (
    TenantGraph as PureTenantGraph,
)
from app._vendor.correlation_core import (
    score_pair as _core_score_pair,
)
from app.services.observations import Observation

THETA = 3
L1_CAP = 18

@dataclass(frozen=True)
class PairScore:
    left: str
    right: str
    l1: int
    l2: int
    l3: int
    shared: tuple[str, ...] = ()
    veto: str | None = None
    #: The shared ambient values that made ``veto`` fire (``kind:value`` per alias
    #: group). Kept structured — not parsed back out of the veto string — because
    #: the diagnostics report lists them to the operator.
    vetoed_by: tuple[str, ...] = ()

    @property
    def total(self) -> int:
        return 0 if self.veto else min(self.l1, L1_CAP) + self.l2 + self.l3

    @property
    def passes(self) -> bool:
        return self.total >= THETA

    def as_dict(self) -> dict:
        return {
            "left": self.left,
            "right": self.right,
            "l1": self.l1,
            "l2": self.l2,
            "l3": self.l3,
            "score": self.total,
            "shared": list(self.shared),
            "veto": self.veto,
            "vetoed_by": list(self.vetoed_by),
        }


class TenantGraph:
    """In-memory bipartite index of observation → keys → observations.

    This mirrors the Neo4j projection closely enough to answer the one question
    scoring needs (``is there a 3-hop path?``) without a network round-trip per
    pair, and it keeps the engine fully testable offline.
    """

    def __init__(
        self,
        observations: Iterable[Observation] = (),
        *,
        hub_host_absolute: int = 50,
        hub_host_ratio: float = 0.25,
        hub_host_min_observations: int = 20,
    ) -> None:
        self._tokens: dict[str, set[str]] = {}
        self._token_weights: dict[str, dict[str, int]] = {}
        self._index: dict[str, set[str]] = defaultdict(set)
        self._path_tokens: dict[str, set[str]] = {}
        self._path_index: dict[str, set[str]] = defaultdict(set)
        self.hub_host_absolute = hub_host_absolute
        self.hub_host_ratio = hub_host_ratio
        self.hub_host_min_observations = hub_host_min_observations
        for observation in observations:
            self.add(observation)

    def add(self, observation: Observation) -> None:
        token_weights = {key.token: key.weight for key in observation.keys}
        tokens = observation.tokens
        self._tokens[observation.key] = tokens
        self._token_weights[observation.key] = token_weights
        for token in tokens:
            self._index[token].add(observation.key)
        path_tokens = {
            token
            for token in tokens
            if not is_ambient_token(token, token_weights.get(token, 0))
        }
        self._path_tokens[observation.key] = path_tokens
        for token in path_tokens:
            self._path_index[token].add(observation.key)

    def tokens(self, node: str) -> set[str]:
        return self._tokens.get(node, set())

    def shares_token(self, a: str, b: str) -> set[str]:
        return self.tokens(a) & self.tokens(b)

    def has_three_hop_path(self, a: str, b: str) -> bool:
        """True when A and B are joined through a third observation.

        The path must use two *distinct* shared keys (K1 for A↔C, K2 for C↔B).
        Ambient weight-one tokens remain available for direct veto diagnostics
        but never enter this traversal index.
        """
        candidates: set[str] = set()
        for token in self._path_tokens.get(a, set()):
            candidates |= self._path_index.get(token, set())
        for token in self._path_tokens.get(b, set()):
            candidates |= self._path_index.get(token, set())
        candidates.discard(a)
        candidates.discard(b)
        for node in candidates:
            common_a = self._path_tokens.get(a, set()) & self._path_tokens.get(node, set())
            common_b = self._path_tokens.get(b, set()) & self._path_tokens.get(node, set())
            if not common_a or not common_b:
                continue
            if (common_a - common_b) or (common_b - common_a):
                return True
        return False

    def candidate_pairs(self) -> set[tuple[str, str]]:
        """Return every unordered pair that shares a positive-weight token."""
        pairs: set[tuple[str, str]] = set()
        for members in self._index.values():
            ordered = sorted(members)
            for left_index, left in enumerate(ordered):
                for right in ordered[left_index + 1 :]:
                    pairs.add((left, right))
        return pairs


def _pure_observation(observation: Observation) -> PureObservation:
    return PureObservation(
        key=observation.key,
        alert_ids=tuple(observation.alert_ids),
        tokens=frozenset(observation.tokens),
        token_weights={key.token: key.weight for key in observation.keys},
        role=observation.role,
        stories=tuple(observation.stories),
        kill_chain=tuple(observation.kill_chain),
        techniques=tuple(observation.techniques),
        time_quality_ok=observation.time_quality_ok,
        first_seen=observation.first_seen,
        last_seen=observation.last_seen,
    )


def score_pair(
    a: Observation,
    b: Observation,
    *,
    graph: TenantGraph | None = None,
    role_overrides: Mapping[str, str] | None = None,
    resolved_asset_tokens: frozenset[str] = frozenset(),
) -> PairScore:
    """Score two observations. ``role_overrides`` is accepted for signature
    stability but roles are already resolved onto each observation."""
    del role_overrides
    if not resolved_asset_tokens:
        resolved_asset_tokens = frozenset(
            {
                *(f"host:{host}" for host in [*a.hosts, *b.hosts]),
                *(f"domain:{domain}" for domain in [*a.domains, *b.domains]),
            }
        )
    pure_graph = None
    if graph is not None:
        pure_observations = []
        for observation_key in graph._tokens:
            pure_observations.append(
                PureObservation(
                    key=observation_key,
                    tokens=frozenset(graph._tokens[observation_key]),
                    token_weights=graph._token_weights[observation_key],
                )
            )
        pure_graph = PureTenantGraph(
            pure_observations,
            hub_host_absolute=graph.hub_host_absolute,
            hub_host_ratio=graph.hub_host_ratio,
            hub_host_min_observations=graph.hub_host_min_observations,
        )

    core_pair = _core_score_pair(
        _pure_observation(a),
        _pure_observation(b),
        graph=pure_graph,
        resolved_asset_tokens=resolved_asset_tokens,
    )
    return PairScore(
        left=core_pair.left,
        right=core_pair.right,
        l1=core_pair.l1,
        l2=core_pair.l2,
        l3=core_pair.l3,
        shared=core_pair.shared,
        veto=core_pair.veto,
        vetoed_by=core_pair.vetoed_by,
    )




def score_matrix(
    observations: Sequence[Observation],
    *,
    graph: TenantGraph | None = None,
    candidate_pairs: set[tuple[str, str]] | None = None,
    external_l3_pairs: set[tuple[str, str]] | None = None,
) -> list[PairScore]:
    """Score candidate pairs that can carry a shared-token L1 contribution."""
    index = graph or TenantGraph(observations)
    by_key = {observation.key: observation for observation in observations}
    pairs = index.candidate_pairs() if candidate_pairs is None else candidate_pairs
    external_pairs = set(external_l3_pairs or ())
    out: list[PairScore] = []
    for left_key, right_key in sorted(pairs):
        left = by_key.get(left_key)
        right = by_key.get(right_key)
        if left is None or right is None or left_key == right_key:
            continue
        pair = score_pair(left, right, graph=index)
        pair_key = tuple(sorted((left_key, right_key)))
        if (
            not pair.veto
            and pair.l1 >= 2
            and pair.l3 == 0
            and pair_key in external_pairs
            and left.time_quality_ok
            and right.time_quality_ok
        ):
            pair = replace(pair, l3=1)
        out.append(pair)
    return out


@dataclass
class Component:
    """A connected group of observations that passed θ."""

    observation_keys: list[str] = field(default_factory=list)
    alert_ids: list[str] = field(default_factory=list)
    score: int = 0
    pairs: list[PairScore] = field(default_factory=list)

    @property
    def size(self) -> int:
        return len(self.alert_ids)


def connected_components(
    observations: Sequence[Observation],
    pairs: Iterable[PairScore],
    *,
    theta: int = THETA,
) -> list[Component]:
    """Union-find over pairs that pass θ; returns components with ≥2 alerts."""
    by_key = {o.key: o for o in observations}
    parent: dict[str, str] = {o.key: o.key for o in observations}
    best: dict[tuple[str, str], PairScore] = {}

    def find(node: str) -> str:
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    def union(x: str, y: str) -> None:
        rx, ry = find(x), find(y)
        if rx != ry:
            parent[ry] = rx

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
        alerts: list[str] = []
        for key in members:
            for alert_id in by_key[key].alert_ids:
                if alert_id not in alerts:
                    alerts.append(alert_id)
        if len(members) < 2 or len(alerts) < 2:
            continue
        internal = [
            p
            for p in best.values()
            if p.left in members and p.right in members and not p.veto and p.total >= theta
        ]
        components.append(
            Component(
                observation_keys=sorted(members),
                alert_ids=alerts,
                score=max((p.total for p in internal), default=0),
                pairs=sorted(internal, key=lambda p: p.total, reverse=True),
            )
        )
    components.sort(key=lambda c: (-c.score, -c.size, c.observation_keys[:1]))
    return components


__all__ = [
    "Component",
    "L1_CAP",
    "PairScore",
    "THETA",
    "TenantGraph",
    "connected_components",
    "score_matrix",
    "score_pair",
]
