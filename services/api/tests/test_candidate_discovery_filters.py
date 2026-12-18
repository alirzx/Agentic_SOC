from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

import pytest
from app.services.candidate_discovery import (
    CandidateDiscovery,
    Observation,
    clear_case_detail_cache,
)


def test_pair_payload_is_capped_but_score_breakdown_uses_full_pairs(monkeypatch) -> None:
    monkeypatch.setenv("AISOC_CORRELATION_PAIR_DETAIL_LIMIT", "50")
    discovery = CandidateDiscovery(session=None, theta=3, lookback_hours=0)
    observations: dict[str, Observation] = {}
    for index in range(100):
        key = f"obs-{index}"
        observations[key] = Observation(
            signature=key,
            alert_ids=[f"alert-{index}"],
            role="general:intrusion",
            techniques=[],
            hosts=[f"host-{index}"],
            users=[],
            ips=[],
            domains=[],
            time_quality="first_event",
        )
    for index in range(600):
        left = f"obs-{index % 100}"
        right = f"obs-{((index // 100) + 1) % 100}"
        discovery.pair_details[(left, right)] = {
            "l1": 1,
            "l2": 0,
            "l3": 0,
            "score": 1,
            "matched": [],
            "l3_via": None,
        }

    payload = discovery._describe_component(
        list(observations),
        observations,
        [],
        evidence_score=600,
        observation_mode="node",
    )

    assert len(payload["pair_scores"]) == 50
    assert payload["pair_payload_truncated"] is True
    assert payload["pair_payload_total"] == 600
    assert payload["pair_payload_limit"] == 50
    assert payload["score_breakdown"]["l1"] == 600


@pytest.mark.asyncio
async def test_case_detail_cache_reuses_base_payload_across_modes(monkeypatch) -> None:
    clear_case_detail_cache()
    discovery = CandidateDiscovery(session=None, theta=3, lookback_hours=0)
    alert_id = "11111111-1111-4111-8111-111111111111"
    observation = Observation(
        signature="entity|T1003|host-1",
        alert_ids=[alert_id],
        role="credential_access:dump",
        techniques=["T1003"],
        hosts=["host-1"],
        users=["alice"],
        ips=[],
        domains=[],
        tokens={"host:host-1", "user:alice"},
        token_weights={"host:host-1": 3, "user:alice": 3},
        time_quality="first_event",
    )
    load_count = {"observations": 0, "alerts": 0}

    async def fake_load_observations(_tenant_id: str, **_kwargs):
        load_count["observations"] += 1
        return {observation.signature: observation}

    async def fake_load_alert_data(_tenant_id: str, _alert_ids: list[str]):
        load_count["alerts"] += 1
        now = datetime.now(UTC)
        return [{"id": alert_id, "created_at": now, "event_time": now, "severity": "high"}]

    monkeypatch.setattr(discovery, "_load_observations", fake_load_observations)
    monkeypatch.setattr(discovery, "_load_alert_data", fake_load_alert_data)

    node_payload = await discovery.describe_alert_set(
        "tenant-cache-test",
        [alert_id],
        case_id="22222222-2222-4222-8222-222222222222",
        observation_mode="node",
    )
    edge_payload = await discovery.describe_alert_set(
        "tenant-cache-test",
        [alert_id],
        case_id="22222222-2222-4222-8222-222222222222",
        observation_mode="edge",
    )

    assert node_payload is not None
    assert edge_payload is not None
    assert load_count == {"observations": 1, "alerts": 1}
    assert node_payload["observations"] == edge_payload["observations"]
    assert node_payload["pair_scores"] == edge_payload["pair_scores"]
    assert node_payload["timeline"] == edge_payload["timeline"]
    assert node_payload["graph_node"] is not None
    assert node_payload["graph_edge"] is not None
    clear_case_detail_cache()


@pytest.mark.asyncio
async def test_case_scoped_observation_loader_queries_distinct_observation_keys() -> None:
    captured: dict[str, object] = {}

    class CaptureResult:
        def mappings(self):
            return []

    class CaptureSession:
        async def execute(self, statement, params):
            captured["sql"] = str(statement)
            captured["params"] = params
            return CaptureResult()

    discovery = CandidateDiscovery(session=CaptureSession(), lookback_hours=0)

    observations = await discovery._load_observations(
        "tenant-1",
        lookback_hours=0,
        case_id="11111111-1111-4111-8111-111111111111",
    )

    sql = str(captured["sql"])
    assert observations == {}
    assert "SELECT DISTINCT" in sql
    assert "o.observation_key" in sql
    assert "case_observation_members" in sql
    assert "case_dedup_witnesses" in sql


def test_candidate_payload_builds_synthetic_dedup_observations():
    from pathlib import Path

    source = (
        Path(__file__).resolve().parents[1]
        / "app"
        / "services"
        / "candidate_discovery.py"
    ).read_text(encoding="utf-8")

    assert 'witness_key = f"dedup:{alert_id}"' in source
    assert '"deduplicated": True' in source
    assert 'dedup_observations' in source or 'witness_observation_keys' in source
    assert 'deduplicated:witness' in source


@pytest.mark.asyncio
async def test_candidate_discovery_skips_low_score_components(monkeypatch) -> None:
    discovery = CandidateDiscovery(session=None, theta=3, lookback_hours=72)

    observations = {
        "obs-a": Observation(
            signature="obs-a",
            alert_ids=["a1"],
            role="attacker",
            techniques=["T1003"],
            hosts=["host-a"],
            users=["alice"],
            ips=[],
            domains=[],
        ),
        "obs-b": Observation(
            signature="obs-b",
            alert_ids=["a2"],
            role="attacker",
            techniques=[],
            hosts=["host-b"],
            users=["bob"],
            ips=[],
            domains=[],
        ),
    }

    async def fake_load_observations(_tenant_id: str):
        return observations

    def fake_score_pairs(_obs_map):
        return {("obs-a", "obs-b"): 2}

    async def fake_load_alert_data(_tenant_id: str, _alert_ids: list[str]):
        now = datetime.now(UTC)
        return [
            {"id": "a1", "created_at": now, "severity": "high"},
            {"id": "a2", "created_at": now, "severity": "high"},
        ]

    async def fake_drop_cased(_tenant_id: str, obs_map):
        return obs_map

    monkeypatch.setattr(discovery, "_load_observations", fake_load_observations)
    monkeypatch.setattr(discovery, "_drop_cased_alerts", fake_drop_cased)

    monkeypatch.setattr(discovery, "_score_pairs", fake_score_pairs)
    monkeypatch.setattr(discovery, "_load_alert_data", fake_load_alert_data)

    results = await discovery.run("tenant-1")

    assert results == []


@pytest.mark.asyncio
async def test_describe_component_builds_synthetic_witness_graph_observation() -> None:
    discovery = CandidateDiscovery(session=None, theta=3, lookback_hours=72)
    canonical = Observation(
        signature="canonical-observation",
        alert_ids=["11111111-1111-4111-8111-111111111111"],
        role="general:intrusion",
        techniques=["T1003.001"],
        hosts=["win-dc-01"],
        users=["administrator"],
        ips=[],
        domains=["win-dc-01.attackrange.local"],
    )
    now = datetime.now(UTC)
    alert_data = [
        {
            "id": "11111111-1111-4111-8111-111111111111",
            "created_at": now,
            "event_time": now,
            "severity": "high",
            "funnel_stage": "cased",
            "mitre_techniques": ["T1003.001"],
            "llm_payload": {"alert_fields": {"dest": "win-dc-01.attackrange.local"}},
        },
        {
            "id": "22222222-2222-4222-8222-222222222222",
            "created_at": now,
            "event_time": now,
            "severity": "medium",
            "funnel_stage": "deduplicated",
            "canonical_alert_id": "11111111-1111-4111-8111-111111111111",
            "mitre_techniques": ["T1003.001"],
            "llm_payload": {"alert_fields": {"dest": "win-dc-02.attackrange.local"}},
        },
    ]

    payload = discovery._describe_component(
        ["canonical-observation"],
        {"canonical-observation": canonical},
        alert_data,
        5,
        observation_mode="node",
    )

    witnesses = [
        observation
        for observation in payload["observations"]
        if observation.get("deduplicated")
    ]
    assert len(witnesses) == 1
    assert witnesses[0]["observation_key"] == "dedup:22222222-2222-4222-8222-222222222222"
    assert any(
        node.get("observation_key") == witnesses[0]["observation_key"]
        for node in payload["graph"]["nodes"]
    )
    loser_timeline = [
        item for item in payload["timeline"] if item.get("deduplicated")
    ]
    assert len(loser_timeline) == 1
    assert loser_timeline[0]["observation_key"] == "dedup:22222222-2222-4222-8222-222222222222"


@pytest.mark.asyncio
async def test_candidate_discovery_stringifies_alert_ids(monkeypatch) -> None:
    discovery = CandidateDiscovery(session=None, theta=3, lookback_hours=72)
    alert_a = UUID("11111111-1111-4111-8111-111111111111")
    alert_b = UUID("22222222-2222-4222-8222-222222222222")

    observations = {
        "obs-a": Observation(
            signature="obs-a",
            alert_ids=[alert_a],
            role="attacker",
            techniques=["T1003"],
            hosts=["host-a"],
            users=["alice"],
            ips=[],
            domains=[],
        ),
        "obs-b": Observation(
            signature="obs-b",
            alert_ids=[alert_b],
            role="attacker",
            techniques=["T1003"],
            hosts=["host-b"],
            users=["alice"],
            ips=[],
            domains=[],
        ),
    }

    async def fake_load_observations(_tenant_id: str):
        return observations

    def fake_score_pairs(_obs_map):
        return {("obs-a", "obs-b"): 3}

    async def fake_load_alert_data(_tenant_id: str, _alert_ids: list[str]):
        now = datetime.now(UTC)
        return [
            {"id": alert_a, "created_at": now, "severity": "high"},
            {"id": alert_b, "created_at": now, "severity": "high"},
        ]

    async def fake_drop_cased(_tenant_id: str, obs_map):
        return obs_map

    monkeypatch.setattr(discovery, "_load_observations", fake_load_observations)
    monkeypatch.setattr(discovery, "_drop_cased_alerts", fake_drop_cased)

    monkeypatch.setattr(discovery, "_score_pairs", fake_score_pairs)
    monkeypatch.setattr(discovery, "_load_alert_data", fake_load_alert_data)

    results = await discovery.run("tenant-1")

    assert results
    assert results[0]["alert_ids"] == [str(alert_a), str(alert_b)]
    assert all(isinstance(item, str) for item in results[0]["alert_ids"])


def _same_alert_observations(alert_id: str) -> dict[str, Observation]:
    """One alert recorded under two observation signatures.

    This is what the all-in-one corpus produced: the ambient set changes the
    strong-key digest between cycles, so ``_persist_observations`` (which unions
    ``alert_ids`` per observation_key) ends up with two rows naming the same
    alert. Measured live: candidate ``component-3b6074d512a2``, 1 alert, 2
    observations, peak link 4 next to the singleton it came from.
    """

    shared = {"host:ar-win-dc", "user:unpriv2"}
    weights = {"host:ar-win-dc": 2, "user:unpriv2": 2}
    return {
        "entity|T1098|7befb2ac35a0cec7": Observation(
            signature="entity|T1098|7befb2ac35a0cec7",
            alert_ids=[alert_id],
            role="general:intrusion",
            techniques=["T1098"],
            hosts=["ar-win-dc", "ar-win-dc.attackrange.local"],
            users=["unpriv2"],
            ips=[],
            domains=["ar-win-dc.attackrange.local"],
            tokens=set(shared),
            token_weights=dict(weights),
            time_quality="alert_time_fallback",
        ),
        "entity|T1098|e7c0b3df388cd92b": Observation(
            signature="entity|T1098|e7c0b3df388cd92b",
            alert_ids=[alert_id],
            role="general:intrusion",
            techniques=["T1098"],
            hosts=["ar-win-dc", "ar-win-dc.attackrange.local"],
            users=["unpriv2"],
            ips=[],
            domains=["ar-win-dc.attackrange.local"],
            tokens=set(shared),
            token_weights=dict(weights),
            time_quality="alert_time_fallback",
        ),
    }


def test_synthetic_witness_observation_is_marked_deduplicated():
    discovery = CandidateDiscovery(session=None, theta=3, lookback_hours=72)
    canonical = Observation(
        signature="canonical-observation",
        alert_ids=["11111111-1111-4111-8111-111111111111"],
        role="general:intrusion",
        techniques=["T1003.001"],
        hosts=["win-dc-01"],
        users=[],
        ips=[],
        domains=["win-dc-01"],
    )
    alert_data = [{
        "id": "22222222-2222-4222-8222-222222222222",
        "created_at": datetime.now(UTC),
        "severity": "high",
        "funnel_stage": "deduplicated",
        "canonical_alert_id": "11111111-1111-4111-8111-111111111111",
        "mitre_techniques": ["T1003.001"],
        "llm_payload": {"alert_fields": {"dest": "win-dc-02"}},
    }]

    payload = discovery._describe_component(
        ["canonical-observation"],
        {"canonical-observation": canonical},
        alert_data,
        5,
        observation_mode="node",
    )

    witness = [
        observation
        for observation in payload["observations"]
        if observation.get("deduplicated")
    ]
    assert len(witness) == 1
    assert witness[0]["observation_key"] == "dedup:22222222-2222-4222-8222-222222222222"
    witness_graph_nodes = [
        node
        for node in payload["graph"]["nodes"]
        if node.get("observation_key") == witness[0]["observation_key"]
    ]
    assert witness_graph_nodes
    assert witness_graph_nodes[0]["deduplicated"] is True


def test_identical_alert_sets_are_never_scored_as_a_pair() -> None:
    """Two rows about the same alert are one action, not a correlation."""

    discovery = CandidateDiscovery(session=None, theta=3, lookback_hours=72)
    observations = _same_alert_observations("33333333-3333-4333-8333-333333333333")

    # The shared host + user would score L1=4 on their own (θ is 3), so an empty
    # result proves the identical-evidence skip, not a low score.
    assert discovery._score_pairs(observations) == {}


@pytest.mark.asyncio
async def test_component_with_a_single_distinct_alert_is_not_a_candidate(monkeypatch) -> None:
    """Even if a pair score exists, one alert cannot be a campaign."""

    discovery = CandidateDiscovery(session=None, theta=3, lookback_hours=72)
    alert = UUID("33333333-3333-4333-8333-333333333333")
    observations = _same_alert_observations(str(alert))

    async def fake_load_observations(_tenant_id: str):
        return observations

    async def fake_drop_cased(_tenant_id: str, obs_map):
        return obs_map

    async def fake_load_alert_data(_tenant_id: str, _alert_ids: list[str]):
        now = datetime.now(UTC)
        return [{"id": alert, "created_at": now, "severity": "medium"}]

    monkeypatch.setattr(discovery, "_load_observations", fake_load_observations)
    monkeypatch.setattr(discovery, "_drop_cased_alerts", fake_drop_cased)
    monkeypatch.setattr(discovery, "_load_alert_data", fake_load_alert_data)
    monkeypatch.setattr(
        discovery,
        "_score_pairs",
        lambda _obs: {
            ("entity|T1098|7befb2ac35a0cec7", "entity|T1098|e7c0b3df388cd92b"): 4
        },
    )

    assert await discovery.run("tenant-1") == []
