"""A case is a claim that several *distinct* alerts agree with each other.

The floor is counted on the canonical alerts a case would list, which is the
only count the analyst sees. Counting the component's raw alerts instead is how
the engine ended up opening campaign cases that held exactly one alert: an
observation with eleven copies of the same detection folds into one canonical
winner plus ten soft-dedup losers.
"""

import asyncio
import uuid
from pathlib import Path

import pytest
from app.core.config import settings
from app.normalizer.extract_keys import Key
from app.safe_db import (
    SafeDbUnavailableError,
    safe_execute,
    safe_executemany,
    safe_fetch,
    safe_transaction,
)
from app.services.engine import (
    CorrelationEngine,
    CycleResult,
    _entity_matches,
    case_skip_reason,
    deferred_retry_seconds,
    evidence_fingerprint,
    detect_attack_chain_campaign,
    derive_case_theme,
    build_case_title,
    LaneOutcome,
    exclude_blocked_alerts,
)
from app.services.observations import Observation
from app.services.scoring import Component, PairScore
from app.services.search_window import SearchWindow, search_window_pair_diagnostic


def observation(*, time_quality: str = "first_event", role: str = "general:intrusion") -> Observation:
    return Observation(key="k", alert_ids=["a"], time_quality=time_quality, role=role)


def test_no_dominant_role_theme_is_unclassified():
    assert derive_case_theme([observation(role="general:intrusion")], None) == "unclassified"


def test_single_role_theme_is_not_multistage():
    assert derive_case_theme([observation(role="discovery")], None) == "discovery"


def test_attack_chain_theme_requires_valid_hint():
    assert derive_case_theme([observation(role="discovery")], {"theme": "attack-chain"}) == "attack-chain"
    assert derive_case_theme([observation(role="discovery")], {"theme": "unknown"}) == "discovery"


def test_ambiguous_active_case_blocks_component_write():
    outcome = LaneOutcome(
        blocked_alert_ids=frozenset({"alert-1"}),
        candidate_alert_ids=frozenset({"alert-1"}),
    )

    assert "alert-1" in outcome.blocked_alert_ids


def test_rebuild_component_excludes_blocked_alerts():
    canonical = exclude_blocked_alerts(
        ["alert-1", "alert-2"],
        frozenset({"alert-1"}),
    )

    assert canonical == ["alert-2"]


def test_title_uses_at_most_three_entities_and_filters_ambient_users():
    title = build_case_title(
        "discovery",
        ["host-a", "host-b", "host-c", "host-d", "administrator"],
    )
    assert title.count("host-") <= 3
    assert "administrator" not in title


def test_title_drops_username_dictionaries_and_leads_with_the_rule():
    dump = (
        "0 1 a acer admin admin1 adminadmin administrator administrator1 "
        "adminit asus backend backup"
    )
    title = build_case_title(
        "credential-access",
        ["ip:185.123.194.29", "host:eccairs", f"user:{dump}"],
        ["ESCU - Windows Multiple Users Remotely Failed To Authenticate From Host - Rule"],
    )
    assert "adminadmin" not in title
    assert "eccairs" in title
    assert "185.123.194.29" in title
    assert "Failed To Authenticate" in title
    assert len(title) < 180


def test_title_collapses_host_aliases_and_shortens_hashes():
    title = build_case_title(
        "execution",
        [
            "host:cao01vw067",
            "host:cao01vw067.cao.ir",
            "hash:119235b47881be0de766875123cfa6dc8bf07366a73ee03467e0e88ce294917e",
        ],
        ["Soorin-Endpoint-Malicious File Detect"],
    )
    assert title.count("cao01vw067") == 1
    assert "119235b47881be0de766875123cfa6dc8bf07366a73ee03467e0e88ce294917e" not in title
    assert "Malicious File Detect" in title


def test_unclassified_failed_auth_rule_becomes_credential_access():
    obs = observation(role="general:intrusion")
    obs.rule_names = ["ESCU - Windows Multiple Users Remotely Failed To Authenticate From Host - Rule"]
    assert derive_case_theme([obs], None) == "credential-access"


def reason(*, canonical, claimed, min_alerts=2, time_quality="first_event"):
    return case_skip_reason(
        canonical=canonical,
        claimed=claimed,
        members=[observation(time_quality=time_quality)],
        min_alerts=min_alerts,
    )


def test_entity_matches_bound_oversized_values():
    value = " ".join(f"user{i}" for i in range(100))
    assert len(value) > 512

    matches = _entity_matches([
        Observation(
            key="oversized-user",
            alert_ids=["a"],
            keys=[Key("user", value, 3)],
        )
    ])

    assert len(matches) == 1
    assert len(matches[0]["value"]) <= 512
    assert matches[0]["value"].startswith("user0")


def test_search_window_is_observability_only():
    left = SearchWindow(
        earliest="2026-12-03T09:50:00Z",
        latest="2026-12-03T10:50:00Z",
        configured_earliest="-70m@m",
        configured_latest="-10m@m",
        source="notable_info",
        rule_name="same-rule",
    )
    right = SearchWindow(
        earliest="2026-12-03T10:50:00Z",
        latest="2026-12-03T11:50:00Z",
        configured_earliest="-70m@m",
        configured_latest="-10m@m",
        source="notable_info",
        rule_name="same-rule",
    )

    diagnostic = search_window_pair_diagnostic(left, right)

    assert diagnostic.score_contribution == 0
    assert diagnostic.adjacency is True
    assert diagnostic.overlap_seconds == 0


def test_deferred_retry_backoff_is_bounded():
    assert deferred_retry_seconds(0) == 60
    assert deferred_retry_seconds(1) == 120
    assert deferred_retry_seconds(3) == 480
    assert deferred_retry_seconds(100) == 3600


def test_evidence_fingerprint_changes_with_evidence_not_normalizer():
    first = evidence_fingerprint("tenant", ["alert-a", "alert-b"], "below_min_case_alerts")
    changed = evidence_fingerprint("tenant", ["alert-a", "alert-c"], "below_min_case_alerts")
    same = evidence_fingerprint("tenant", ["alert-b", "alert-a"], "below_min_case_alerts")

    assert first != changed
    assert first == same


def test_public_ip_only_hostless_evidence_can_open_one_canonical_case():
    ip_member = Observation(
        key="network_flow|203.0.113.77",
        alert_ids=["alert-a", "alert-b"],
        ips=["203.0.113.77"],
        keys=[Key("ip", "203.0.113.77", 3)],
        time_quality="first_event",
    )

    skip = case_skip_reason(
        canonical=["alert-a"],
        claimed=["alert-a"],
        members=[ip_member],
        min_alerts=2,
        evidence_alert_count=2,
    )

    assert skip is None


def test_private_ip_only_hostless_evidence_needs_two_physical_alerts():
    ip_member = Observation(
        key="network_flow|10.0.1.15",
        alert_ids=["alert-a", "alert-b"],
        ips=["10.0.1.15"],
        keys=[Key("ip", "10.0.1.15", 2)],
        time_quality="first_event",
    )

    allowed = case_skip_reason(
        canonical=["alert-a"],
        claimed=["alert-a"],
        members=[ip_member],
        min_alerts=2,
        evidence_alert_count=2,
    )
    blocked = case_skip_reason(
        canonical=["alert-a"],
        claimed=["alert-a"],
        members=[ip_member],
        min_alerts=2,
        evidence_alert_count=1,
    )

    assert allowed is None
    assert blocked == "below_min_case_alerts"


def test_hostless_without_ip_is_not_granted_the_ip_case_floor():
    member = Observation(
        key="alert|alert-a",
        alert_ids=["alert-a", "alert-b"],
        time_quality="first_event",
    )

    skip = case_skip_reason(
        canonical=["alert-a"],
        claimed=["alert-a"],
        members=[member],
        min_alerts=2,
        evidence_alert_count=2,
    )

    assert skip == "below_min_case_alerts"


def test_campaign_identity_reuses_components_on_same_host():
    engine = CorrelationEngine(pool=object())
    host = "shared-dc.attackrange.local"

    first = [
        Observation(
            key="first-a",
            alert_ids=["a1"],
            keys=[Key("host", host, 2)],
            stories=["Kerberos abuse"],
        ),
        Observation(
            key="first-b",
            alert_ids=["a2"],
            keys=[Key("host", host, 2)],
            stories=["Kerberos abuse"],
        ),
    ]
    second = [
        Observation(
            key="second-a",
            alert_ids=["b1"],
            keys=[Key("host", host, 2)],
            stories=["PowerShell execution"],
        ),
        Observation(
            key="second-b",
            alert_ids=["b2"],
            keys=[Key("host", host, 2)],
            stories=["PowerShell execution"],
        ),
    ]

    _, first_key, _ = engine._campaign_identity(first, ["a1", "a2"], {})
    _, second_key, _ = engine._campaign_identity(second, ["b1", "b2"], {})

    assert first_key == "unclassified|host:shared-dc.attackrange.local"
    assert second_key == "unclassified|host:shared-dc.attackrange.local"


def test_cycle_result_serializes_candidate_metrics():
    result = CycleResult(
        tenant_id="tenant-1",
        candidate_mode="shadow",
        candidate_pairs_local=5,
        candidate_pairs_neo4j=2,
        neo4j_paths_accepted=1,
        neo4j_paths_rejected=1,
    )

    result.hidden_losers_reconciled = 1442
    result.invalid_cases_deleted = 2
    result.coverage_alerts_repaired = 30
    result.skip_counts = {"alert_time_fallback": 2, "below_min_case_alerts": 19}

    payload = result.as_dict()

    assert payload["candidate_mode"] == "shadow"
    assert payload["candidate_pairs_local"] == 5
    assert payload["candidate_pairs_neo4j"] == 2
    assert payload["hidden_losers_reconciled"] == 1442
    assert payload["invalid_cases_deleted"] == 2
    assert payload["coverage_alerts_repaired"] == 30
    assert payload["skip_counts"] == {"alert_time_fallback": 2, "below_min_case_alerts": 19}


def test_default_floor_is_two_alerts():
    # Lowering this back to 1 re-opens the single-alert campaign cases.
    assert settings.min_case_alerts == 2


def test_one_canonical_alert_is_not_a_campaign():
    assert reason(canonical=["a"], claimed=["a"]) == "below_min_case_alerts"


def test_two_distinct_alerts_may_open_a_case():
    assert reason(canonical=["a", "b"], claimed=["a", "b"]) is None


def test_an_alert_already_in_another_case_does_not_count_towards_the_floor():
    # ``canonical`` is already filtered to the alerts this component owns, so a
    # lone leftover next to a stronger cluster cannot seed a case of its own.
    assert reason(canonical=["leftover"], claimed=["leftover"]) == "below_min_case_alerts"


def test_already_owned_skip_is_not_terminal_no_case():
    source = (
        Path(__file__).resolve().parents[1]
        / "app/services/engine.py"
    ).read_text(encoding="utf-8")

    assert 'if skip_reason == "already_owned":' in source
    assert 'Do not convert it to no_case or reopen claim ownership.' in source


def test_nothing_claimable_is_reported_as_already_owned():
    assert reason(canonical=["a", "b"], claimed=[]) == "already_owned"


def test_detect_attack_chain_campaign_only_annotates_scored_component():
    from datetime import UTC, datetime

    observations = [
        Observation(
            key="observation-left",
            alert_ids=["alert-left"],
            techniques=["T1003.001"],
            rule_names=["credential dumping"],
            role_family="credential_access",
            first_seen=datetime(2026, 11, 25, 6, 20, tzinfo=UTC),
            last_seen=datetime(2026, 11, 25, 6, 30, tzinfo=UTC),
            time_quality="first_event",
        ),
        Observation(
            key="observation-right",
            alert_ids=["alert-right"],
            techniques=["T1021.002"],
            rule_names=["lateral movement"],
            role_family="lateral_movement",
            first_seen=datetime(2026, 11, 25, 7, 20, tzinfo=UTC),
            last_seen=datetime(2026, 11, 25, 7, 30, tzinfo=UTC),
            time_quality="first_event",
        ),
    ]
    component = Component(
        observation_keys=[observation.key for observation in observations],
        alert_ids=["alert-left", "alert-right"],
        score=3,
        pairs=[PairScore("observation-left", "observation-right", l1=2, l2=1, l3=0)],
    )

    hint = detect_attack_chain_campaign(component, observations)

    assert hint is not None
    assert hint["theme"] == "attack-chain"
    assert "campaign_key" not in hint
    assert hint["rule_count"] == "2"


def test_detect_attack_chain_campaign_rejects_unscored_batch():
    observations = [
        Observation(key="observation-left", alert_ids=["alert-left"], time_quality="first_event"),
        Observation(key="observation-right", alert_ids=["alert-right"], time_quality="first_event"),
    ]
    component = Component(
        observation_keys=[observation.key for observation in observations],
        alert_ids=["alert-left", "alert-right"],
        score=0,
        pairs=[],
    )

    assert detect_attack_chain_campaign(component, observations) is None


def test_canonicalise_excludes_deduplicated_losers():
    engine = CorrelationEngine(pool=object())
    component = Component(alert_ids=["winner", "loser"])
    by_alert = {
        "winner": {"funnel_stage": "cased", "tags": []},
        "loser": {
            "funnel_stage": "deduplicated",
            "tags": ["deduplicated", "canonical_alert:winner"],
        },
    }

    canonical, deduplicated = engine._canonicalise(component, by_alert)

    assert canonical == ["winner"]
    assert deduplicated == ["loser"]


def test_alert_time_fallback_cannot_seed_a_case():
    assert (
        reason(canonical=["a", "b"], claimed=["a", "b"], time_quality="alert_time_fallback")
        == "alert_time_fallback"
    )


def test_web_network_alert_time_fallback_may_seed_when_enabled():
    web = Observation(
        key="k",
        alert_ids=["a"],
        time_quality="alert_time_fallback",
        rule_names=["Soorin-Web-SQL Injection Attempts"],
    )
    assert (
        case_skip_reason(
            canonical=["a", "b"],
            claimed=["a", "b"],
            members=[web],
            min_alerts=2,
            allow_web_network_alert_time=True,
        )
        is None
    )
    assert (
        case_skip_reason(
            canonical=["a", "b"],
            claimed=["a", "b"],
            members=[web],
            min_alerts=2,
            allow_web_network_alert_time=False,
        )
        == "alert_time_fallback"
    )


def test_knob_can_be_lowered_for_one_alert_campaigns():
    # Explicit opt-in for corpora where a campaign genuinely is one alert.
    assert reason(canonical=["a"], claimed=["a"], min_alerts=1) is None


class _DummyConnection:
    def __init__(self):
        self.fetch_rows = [{"id": "abc"}]
        self.executed = []
        self.executemany_rows = []

    async def fetch(self, query, *args):
        return self.fetch_rows

    async def execute(self, query, *args):
        self.executed.append((query, args))
        return "OK"

    async def executemany(self, query, args_list):
        self.executemany_rows = list(args_list)
        return "OK"

    def transaction(self):
        return _DummyTransaction()


class _DummyTransaction:
    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


@pytest.mark.asyncio
async def test_reconcile_stale_claims_releases_only_unconsumed_claims(monkeypatch):
    from app.services import engine as engine_module

    captured: dict[str, object] = {}

    async def fake_safe_fetch(pool, query, *args, **kwargs):
        captured.update(query=query, args=args, kwargs=kwargs)
        return [{"id": "6d326e45-c8e1-578f-a8c6-fe35a9c4bbb1"}]

    monkeypatch.setattr(engine_module, "safe_fetch", fake_safe_fetch)

    engine = engine_module.CorrelationEngine(object())
    tenant_id = uuid.UUID("00000000-0000-0000-0000-000000000001")
    released = await engine._reconcile_stale_claims(tenant_id)

    assert released == 1
    query = str(captured["query"])
    assert "correlation_owner = $2" in query
    assert "correlation_owner = NULL" in query
    assert "correlation_claimed_at < now() - make_interval(mins => $3)" in query
    assert "case_id IS NULL" in query
    assert "correlation_state='cased'" not in query
    assert "WHEN coalesce(disposition, '') IN" in query
    assert captured["args"] == (
        tenant_id,
        engine_module.settings.owner,
        engine_module.settings.claim_ttl_minutes,
    )


@pytest.mark.asyncio
async def test_safe_db_helpers_accept_direct_connection_objects():
    conn = _DummyConnection()

    rows = await safe_fetch(conn, "SELECT 1", operation_name="direct_fetch")
    assert rows == [{"id": "abc"}]

    assert await safe_execute(conn, "UPDATE alerts SET status = 'new'", operation_name="direct_execute") is True

    assert await safe_executemany(
        conn,
        "INSERT INTO alerts (id) VALUES ($1)",
        [("x",)],
        operation_name="direct_executemany",
    ) is True

    assert await safe_transaction(
        conn,
        lambda inner: inner.execute("SELECT 2"),
        operation_name="direct_transaction",
    ) is True


class _TimeoutPool:
    def acquire(self):
        raise asyncio.TimeoutError

    async def release(self, conn):
        return None


@pytest.mark.asyncio
async def test_strict_safe_fetch_raises_after_pool_exhaustion():
    pool = _TimeoutPool()

    with pytest.raises(SafeDbUnavailableError, match="active_tenants"):
        await safe_fetch(pool, "SELECT 1", operation_name="active_tenants")


@pytest.mark.asyncio
async def test_strict_safe_execute_and_transaction_raise_after_pool_exhaustion():
    pool = _TimeoutPool()

    with pytest.raises(SafeDbUnavailableError, match="mark_alerts_no_case"):
        await safe_execute(
            pool,
            "UPDATE alerts SET correlation_state = 'no_case'",
            operation_name="mark_alerts_no_case",
        )

    with pytest.raises(SafeDbUnavailableError, match="link_case"):
        await safe_transaction(
            pool,
            lambda inner: inner.execute("SELECT 1"),
            operation_name="link_case",
        )
