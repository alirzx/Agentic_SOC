"""L1/L2/L3 scoring, θ gating, C2 veto and time-quality rules."""

from __future__ import annotations

from datetime import UTC, datetime

from app.normalizer.extract_keys import Key
from app.services.candidates import CandidateSet, GraphPathEvidence, validate_neo4j_paths
from app.services.observations import Observation, parse_time
from app.services.scoring import (
    THETA,
    TenantGraph,
    connected_components,
    score_matrix,
    score_pair,
)


def obs(
    key: str,
    *,
    hosts: tuple[str, ...] = (),
    users: tuple[str, ...] = (),
    ips: tuple[str, ...] = (),
    guids: tuple[str, ...] = (),
    techniques: tuple[str, ...] = (),
    stories: tuple[str, ...] = (),
    kill_chain: tuple[str, ...] = (),
    role: str = "general:intrusion",
    time_quality: str = "first_event",
    first_seen: datetime | None = None,
    last_seen: datetime | None = None,
    alerts: tuple[str, ...] = (),
    extra: tuple[Key, ...] = (),
) -> Observation:
    keys = (
        [Key("host", h, 2) for h in hosts]
        + [Key("user", u, 2) for u in users]
        + [Key("ip", i, 2) for i in ips]
        + [Key("process_guid", g, 3, scope=hosts[0] if hosts else None) for g in guids]
        + list(extra)
    )
    return Observation(
        key=key,
        alert_ids=list(alerts) or [key],
        keys=keys,
        hosts=list(hosts),
        users=list(users),
        ips=list(ips),
        process_guids=list(guids),
        techniques=list(techniques),
        stories=list(stories),
        kill_chain=list(kill_chain),
        role=role,
        first_seen=first_seen or datetime(2026, 11, 8, 18, 0, tzinfo=UTC),
        last_seen=last_seen or datetime(2026, 11, 8, 19, 0, tzinfo=UTC),
        time_quality=time_quality,
    )


def test_shared_entities_sum_into_l1():
    a = obs("a", hosts=("srv1",), users=("alice",))
    b = obs("b", hosts=("srv1",), users=("alice",))
    pair = score_pair(a, b)

    assert pair.l1 == 4
    assert pair.l2 == 0  # no MITRE context on either side
    assert pair.l3 == 0  # direct overlap only
    assert pair.total == 4
    assert pair.passes


def test_unrelated_observations_do_not_correlate():
    a = obs("a", hosts=("srv1",), techniques=("T1003.001",))
    b = obs("b", hosts=("srv2",), techniques=("T1195.002",))
    pair = score_pair(a, b)

    assert pair.l1 == 0
    assert pair.total < THETA
    assert not pair.passes


def test_alias_spellings_of_one_host_do_not_inflate_l1():
    """One host fact is 2 points, not 6 (FQDN + short alias + domain twin).

    Regression guard for real Case 1 data: with aliases summed as independent
    evidence, a single shared DC cleared θ=3 on the hostname alone and
    unrelated alerts merged into one case.
    """
    keys = [
        Key("host", "ar-win-dc.attackrange.local", 2),
        Key("host", "ar-win-dc", 2, alias=True),
        Key("domain", "ar-win-dc.attackrange.local", 2, alias=True),
        Key("user", "administrator", 2),
    ]
    a = obs("a", extra=tuple(keys))
    b = obs("b", extra=tuple(keys))

    assert score_pair(a, b).l1 == 4  # host 2 + user 2


def test_host_alone_needs_progression_or_graph_evidence():
    a = obs("a", hosts=("ar-win-dc.attackrange.local",), techniques=("T1003.002",))
    b = obs("b", hosts=("ar-win-dc.attackrange.local",), techniques=("T1003.002",))

    pair = score_pair(a, b)
    assert pair.l1 == 2
    assert pair.total == 2  # same action, same host: below θ
    assert not pair.passes


def test_public_ip_alone_can_pass_theta():
    public_ip = Key("ip", "203.0.113.77", 3)
    a = obs("a", extra=(public_ip,))
    b = obs("b", extra=(public_ip,))

    pair = score_pair(a, b)

    assert pair.l1 == 3
    assert pair.total == 3
    assert pair.passes


def test_private_ip_alone_is_vetoed_without_asset_resolution():
    private_ip = Key("ip", "10.0.1.15", 2)
    a = obs("a", ips=("10.0.1.15",), extra=(private_ip,), techniques=("T1071.001",))
    b = obs("b", ips=("10.0.1.15",), extra=(private_ip,), techniques=("T1071.001",))

    pair = score_pair(a, b)

    assert pair.l1 == 2
    assert pair.veto == "unresolved_private_ip_only"
    assert pair.total == 0


def test_private_ip_with_resolved_asset_is_not_vetoed():
    private_ip = Key("ip", "10.0.1.15", 2)
    a = obs("a", hosts=("srv1",), ips=("10.0.1.15",), extra=(private_ip,), techniques=("T1071.001",))
    b = obs("b", hosts=("srv1",), ips=("10.0.1.15",), extra=(private_ip,), techniques=("T1071.001",))

    pair = score_pair(
        a,
        b,
        resolved_asset_tokens=frozenset({"host:srv1"}),
    )

    assert pair.veto is None


def test_l3_requires_a_third_observation_with_two_distinct_keys():
    """A–K1–C–K2–B is a graph path; A–K1–B alone is just L1."""
    # a and b share the account, and the host/IP pair is joined through c.
    a = obs("a", hosts=("srv1",), users=("alice",))
    b = obs("b", ips=("10.0.0.5",), users=("alice",))
    c = obs("c", hosts=("srv1",), ips=("10.0.0.5",))
    graph = TenantGraph([a, b, c])

    bridged = score_pair(a, b, graph=graph)
    assert bridged.l1 == 2  # user:alice
    assert bridged.l3 == 1  # srv1 ↔ c ↔ 10.0.0.5 through distinct keys

    # Same L1 without the intermediate observation: no graph path, no L3.
    lonely_graph = TenantGraph([a, b])
    direct = score_pair(a, b, graph=lonely_graph)
    assert direct.l1 == 2
    assert direct.l3 == 0

    # L3 is gated on L1 ≥ 2: a path alone never scores.
    x = obs("x", hosts=("srv1",))
    y = obs("y", ips=("10.0.0.5",))
    unlinked = score_pair(x, y, graph=TenantGraph([x, y, c]))
    assert unlinked.l1 == 0
    assert unlinked.l3 == 0


def test_alert_time_fallback_earns_no_context_points():
    a = obs("a", hosts=("srv1",), techniques=("T1003.001",), kill_chain=("Exploitation",), time_quality="alert_time_fallback")
    b = obs("b", hosts=("srv1",), techniques=("T1195.002",), kill_chain=("Delivery",))
    pair = score_pair(a, b)

    assert pair.l1 == 2
    assert pair.l2 == 0
    assert pair.l3 == 0
    assert pair.total == 2


def test_kill_chain_progression_adds_l2():
    a = obs("a", hosts=("srv1",), techniques=("T1003.001",), kill_chain=("Exploitation",))
    b = obs(
        "b",
        hosts=("srv1",),
        techniques=("T1048.003",),
        kill_chain=("Exfiltration",),
        first_seen=datetime(2026, 11, 8, 20, 0, tzinfo=UTC),
        last_seen=datetime(2026, 11, 8, 21, 0, tzinfo=UTC),
    )
    pair = score_pair(a, b)

    assert pair.l1 == 2
    assert pair.l2 == 1
    assert pair.total == 3
    assert pair.passes


def test_distinct_techniques_alone_do_not_add_l2():
    a = obs("a", hosts=("srv1",), techniques=("T1003.001",))
    b = obs("b", hosts=("srv1",), techniques=("T1021.002",))

    pair = score_pair(a, b)

    assert pair.l2 == 0
    assert pair.total == 2


def test_reversed_kill_chain_timing_does_not_add_l2():
    earlier_phase_later_time = obs(
        "earlier-phase",
        hosts=("srv1",),
        kill_chain=("Exploitation",),
        first_seen=datetime(2026, 11, 8, 20, 0, tzinfo=UTC),
        last_seen=datetime(2026, 11, 8, 20, 30, tzinfo=UTC),
    )
    later_phase_earlier_time = obs(
        "later-phase",
        hosts=("srv1",),
        kill_chain=("Exfiltration",),
        first_seen=datetime(2026, 11, 8, 18, 0, tzinfo=UTC),
        last_seen=datetime(2026, 11, 8, 18, 30, tzinfo=UTC),
    )

    assert score_pair(earlier_phase_later_time, later_phase_earlier_time).l2 == 0


def test_high_degree_host_only_pair_is_vetoed_even_with_l3_context():
    host = "hub-dc.corp.local"
    a = obs("a", hosts=(host,), stories=("Endpoint compromise",))
    b = obs("b", hosts=(host,), stories=("Endpoint compromise",))
    observations = [a, b]
    observations.extend(
        obs(f"filler-{index}", hosts=(host,))
        for index in range(60)
    )

    pair = score_pair(a, b, graph=TenantGraph(observations))

    assert pair.veto == "hub_host_only:host:hub-dc.corp.local"
    assert pair.total == 0


def test_small_single_host_corpus_is_not_hub_vetoed():
    a = obs("a", hosts=("small-host",), stories=("Endpoint",))
    b = obs("b", hosts=("small-host",), stories=("Endpoint",))

    pair = score_pair(a, b, graph=TenantGraph([a, b]))

    assert pair.veto is None
    assert pair.passes


def test_distinct_c2_frameworks_are_vetoed():
    a = obs("a", hosts=("srv1",), techniques=("T1071.001",), role="c2:sliver")
    b = obs("b", hosts=("srv1",), techniques=("T1071.001",), role="c2:cobalt strike")
    pair = score_pair(a, b)

    assert pair.veto is not None
    assert pair.total == 0
    assert not pair.passes


def test_pair_sharing_only_ambient_keys_is_vetoed():
    """A tenant-wide domain plus other wallpaper must not reach θ on its own.

    Each of these keys is weak because ``extract_keys`` downgraded it: the AD
    domain of the tenant, a hub host and a high-frequency account. Three weak
    values used to sum to 3 = θ, which is how unrelated activity on one tenant
    domain correlated itself into a case.
    """

    wallpaper = (
        Key("domain", "attackrange.local", 1),
        Key("host", "win-dc-attack-range-84", 1),
        Key("user", "administrator", 1),
    )
    a = obs("a", extra=wallpaper)
    b = obs("b", extra=wallpaper)

    pair = score_pair(a, b)

    assert pair.veto is not None
    assert pair.veto.startswith("ambient_keys_only")
    assert pair.total == 0
    assert not pair.passes
    assert connected_components([a, b], score_matrix([a, b])) == []


def test_one_specific_key_keeps_an_otherwise_ambient_pair():
    wallpaper = (
        Key("domain", "attackrange.local", 1),
        Key("host", "win-dc-attack-range-84", 1),
        Key("hash", "9f2c1d", 3),
    )
    a = obs("a", extra=wallpaper)
    b = obs("b", extra=wallpaper)

    pair = score_pair(a, b)

    assert pair.veto is None
    # Ambient keys are listed on the pair but worth nothing: only the hash is
    # evidence. Counting the domain and the hub host as 1 each would let a
    # tenant-wide value lift a borderline pair over θ.
    assert pair.l1 == 3
    assert pair.passes


def test_ambient_alias_group_needs_every_twin_to_be_ambient():
    """An alias twin cannot launder a strong key into ambience (or back)."""

    # The domain twin of an FQDN collapses onto the host's alias group; the host
    # key is medium (a rare server), so the group is informative.
    a = obs("a", extra=(Key("host", "win-dc-01", 2), Key("domain", "win-dc-01.corp.local", 1)))
    b = obs("b", extra=(Key("host", "win-dc-01", 2), Key("domain", "win-dc-01.corp.local", 1)))

    assert score_pair(a, b).veto is None


def test_host_plus_ambient_account_is_vetoed():
    a = obs("a", hosts=("srv1",), users=("administrator",))
    b = obs("b", hosts=("srv1",), users=("administrator",))

    pair = score_pair(a, b)

    assert pair.veto == "asset_ambient_identity_only"
    assert pair.total == 0


def test_host_plus_process_guid_can_pass():
    a = obs("a", hosts=("srv1",), guids=("guid-a",))
    b = obs("b", hosts=("srv1",), guids=("guid-a",))

    pair = score_pair(a, b)

    assert pair.veto is None
    assert pair.total >= THETA


def test_connected_components_require_two_observations():
    a = obs("a", hosts=("srv1",), users=("alice",), alerts=("a1",))
    b = obs("b", hosts=("srv1",), users=("alice",), alerts=("b1", "b2"))
    components = connected_components([a, b], score_matrix([a, b]))

    assert len(components) == 1
    assert components[0].alert_ids == ["a1", "b1", "b2"]
    assert components[0].score >= THETA


def test_single_observation_never_becomes_a_case():
    a = obs("a", hosts=("srv1",), users=("administrator",))
    assert connected_components([a], score_matrix([a])) == []


def test_validate_neo4j_path_accepts_only_cross_cycle_evidence():
    left = obs("left", hosts=("srv1",), time_quality="first_event")
    right = obs("right", hosts=("srv1",), time_quality="first_event")
    local_pair = score_pair(left, right, graph=TenantGraph([left, right]))
    path = GraphPathEvidence(
        left="left",
        right="right",
        pivot="prior-cycle",
        left_relation="INVOKES_PROCESS",
        left_entity="srv1|guid",
        right_relation="MATCHES_HASH",
        right_entity="sha256:abc",
        left_version="2.1.0",
        right_version="2.1.0",
        pivot_version="2.1.0",
        left_first_seen=left.first_seen,
        right_first_seen=right.first_seen,
        pivot_first_seen=left.first_seen,
    )
    candidates = CandidateSet()
    candidates.add_path(path)

    validation = validate_neo4j_paths(
        candidates,
        {"left": left, "right": right},
        {("left", "right"): local_pair},
        normalizer_version="2.1.0",
        allow_cross_cycle=True,
        max_path_span_seconds=259200,
    )

    assert validation.accepted_pairs == {("left", "right")}
    assert validation.rejected == ()


def test_validate_neo4j_path_rejects_locally_vetoed_pair():
    host = "hub-dc.corp.local"
    left = obs("left", hosts=(host,))
    right = obs("right", hosts=(host,))
    graph_observations = [
        left,
        right,
        *(obs(f"filler-{index}", hosts=(host,)) for index in range(60)),
    ]
    local_pair = score_pair(left, right, graph=TenantGraph(graph_observations))
    candidates = CandidateSet()
    candidates.add_path(
        GraphPathEvidence(
            left="left",
            right="right",
            pivot="prior-cycle",
            left_relation="INVOKES_PROCESS",
            left_entity="srv1|guid",
            right_relation="MATCHES_HASH",
            right_entity="sha256:abc",
            left_version="2.1.0",
            right_version="2.1.0",
            pivot_version="2.1.0",
            left_first_seen=left.first_seen,
            right_first_seen=right.first_seen,
            pivot_first_seen=left.first_seen,
        )
    )

    validation = validate_neo4j_paths(
        candidates,
        {"left": left, "right": right},
        {("left", "right"): local_pair},
        normalizer_version="2.1.0",
        allow_cross_cycle=True,
        max_path_span_seconds=259200,
    )

    assert validation.accepted_pairs == set()
    assert validation.rejected[0][1].startswith("local_veto:hub_host_only:")


def test_candidate_set_normalizes_naive_graph_timestamps():
    candidates = CandidateSet.from_neo4j_rows(
        [
            {
                "left_id": "left",
                "right_id": "right",
                "pivot_id": "pivot",
                "left_relation": "USES_IP",
                "left_entity": "10.0.0.1",
                "right_relation": "MATCHES_HASH",
                "right_entity": "sha256:abc",
                "left_version": "2.1.0",
                "right_version": "2.1.0",
                "pivot_version": "2.1.0",
                "left_first_seen": "2026-11-30 10:00:00",
                "right_first_seen": "2026-11-30 10:10:00",
                "pivot_first_seen": "2026-11-30 10:05:00",
            }
        ]
    )

    evidence = candidates.paths[("left", "right")][0]
    assert evidence.left_first_seen is not None
    assert evidence.left_first_seen.tzinfo is UTC


def test_validate_neo4j_path_rejects_excessive_temporal_span():
    left = obs(
        "left",
        hosts=("srv1",),
        first_seen=datetime(2026, 11, 1, tzinfo=UTC),
    )
    right = obs(
        "right",
        hosts=("srv1",),
        first_seen=datetime(2026, 11, 2, tzinfo=UTC),
    )
    local_pair = score_pair(left, right, graph=TenantGraph([left, right]))
    candidates = CandidateSet()
    candidates.add_path(
        GraphPathEvidence(
            left="left",
            right="right",
            pivot="prior-cycle",
            left_relation="INVOKES_PROCESS",
            left_entity="srv1|guid",
            right_relation="MATCHES_HASH",
            right_entity="sha256:abc",
            left_version="2.1.0",
            right_version="2.1.0",
            pivot_version="2.1.0",
            left_first_seen=left.first_seen,
            right_first_seen=right.first_seen,
            pivot_first_seen=datetime(2026, 11, 20, tzinfo=UTC),
        )
    )

    validation = validate_neo4j_paths(
        candidates,
        {"left": left, "right": right},
        {("left", "right"): local_pair},
        normalizer_version="2.1.0",
        allow_cross_cycle=True,
        max_path_span_seconds=259200,
    )

    assert validation.accepted_pairs == set()
    assert validation.rejected == ((('left', 'right'), "path_span_exceeded"),)


def test_1071_bulk_shape_never_forms_one_exhaustive_component():
    observations = []
    group_count = 11
    alert_offset = 0
    for index in range(591):
        group = index % group_count
        alert_count = 2 if index < 480 else 1
        alert_ids = tuple(
            f"alert-{alert_offset + member}"
            for member in range(alert_count)
        )
        alert_offset += alert_count
        observation = obs(
            f"observation-{index}",
            hosts=(f"incident-host-{group}",),
            stories=(f"Incident story {group}",),
            techniques=(f"T{(index % 44) + 1000}",),
            time_quality="alert_time_fallback" if index < 48 else "first_event",
            alerts=alert_ids,
        )
        observation.rule_names = [f"rule-{index % 57}"]
        observations.append(observation)

    assert alert_offset == 1071
    assert sum(observation.time_quality == "first_event" for observation in observations) == 543
    assert sum(observation.time_quality == "alert_time_fallback" for observation in observations) == 48

    components = connected_components(observations, score_matrix(observations))

    assert len(components) > 1
    assert all(len(component.alert_ids) < 1071 for component in components)
    assert max(len(component.alert_ids) for component in components) <= 110


def test_external_l3_only_enriches_a_valid_local_pair():
    a = obs("a", hosts=("srv1",))
    b = obs("b", hosts=("srv1",))
    baseline = score_matrix([a, b])
    enriched = score_matrix(
        [a, b],
        external_l3_pairs={("a", "b")},
    )

    assert baseline[0].total == 2
    assert enriched[0].l3 == 1
    assert enriched[0].passes


def test_external_l3_cannot_bypass_hub_veto():
    host = "hub-dc.corp.local"
    observations = [obs("a", hosts=(host,)), obs("b", hosts=(host,))]
    observations.extend(
        obs(f"filler-{index}", hosts=(host,))
        for index in range(60)
    )

    pairs = score_matrix(observations, external_l3_pairs={("a", "b")})
    enriched = next(pair for pair in pairs if (pair.left, pair.right) == ("a", "b"))

    assert enriched.veto.startswith("hub_host_only:")
    assert enriched.l3 == 0
    assert enriched.total == 0


def test_candidate_pairs_are_complete_and_preserve_components():
    observations = [
        obs("a", hosts=("srv1",), users=("alice",)),
        obs("b", hosts=("srv1",), users=("bob",)),
        obs("c", ips=("10.0.0.5",), users=("alice",)),
        obs("unrelated", hosts=("srv9",), users=("charlie",)),
    ]
    graph = TenantGraph(observations)
    all_pairs = [
        score_pair(left, right, graph=graph)
        for index, left in enumerate(observations)
        for right in observations[index + 1 :]
    ]

    candidates = graph.candidate_pairs()
    candidate_pairs = score_matrix(observations, graph=graph, candidate_pairs=candidates)
    empty_pairs = score_matrix(observations, graph=graph, candidate_pairs=set())

    passing = {(pair.left, pair.right) for pair in all_pairs if pair.passes}
    assert passing <= candidates
    assert [
        (component.observation_keys, component.alert_ids)
        for component in connected_components(observations, candidate_pairs)
    ] == [
        (component.observation_keys, component.alert_ids)
        for component in connected_components(observations, all_pairs)
    ]
    assert empty_pairs == []


def test_parse_time_accepts_splunk_offsets():
    parsed = parse_time("2026-11-08T19:53:51+0330")
    assert parsed is not None
    assert parsed.utcoffset().total_seconds() == 3 * 3600 + 30 * 60
    assert parse_time("null") is None
    assert parse_time("not-a-time") is None
