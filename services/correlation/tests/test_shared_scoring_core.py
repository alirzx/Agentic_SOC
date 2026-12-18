from app._vendor.correlation_core import (
    EvidenceFamily,
    PureObservation,
    TenantGraph,
    account_evidence_state,
    alias_group,
    classify_evidence_families,
    is_ambient_account,
    is_ambient_token,
    normalize_account_identity,
    roles_conflict,
    score_pair,
)


def test_shared_core_calculates_stable_l1_and_veto():
    left = PureObservation(
        key="left",
        alert_ids=("a",),
        tokens=frozenset({"host:win-dc", "user:alice"}),
        token_weights={"host:win-dc": 2, "user:alice": 2},
        role="credential_access:lsass",
        time_quality_ok=True,
    )
    right = PureObservation(
        key="right",
        alert_ids=("b",),
        tokens=frozenset({"host:win-dc", "user:alice"}),
        token_weights={"host:win-dc": 2, "user:alice": 2},
        role="credential_access:lsass",
        time_quality_ok=True,
    )

    pair = score_pair(left, right, graph=TenantGraph([left, right]))
    assert pair.l1 == 4
    assert pair.l2 == 0
    assert pair.l3 == 0
    assert pair.total == 4


def test_alias_and_ambient_contracts():
    assert alias_group("host:win-dc.attackrange.local") == ("host", "win-dc")
    assert is_ambient_token("host:win-dc", 1) is True
    assert is_ambient_token("host:win-dc", 2) is False


def test_weak_typed_artifacts_cannot_reach_theta_without_real_evidence():
    left = PureObservation(
        key="left",
        tokens=frozenset({"user_agent:curl/8.1", "signature:sig-a"}),
        token_weights={"user_agent:curl/8.1": 1, "signature:sig-a": 1},
        stories=("C2",),
        time_quality_ok=True,
    )
    right = PureObservation(
        key="right",
        tokens=left.tokens,
        token_weights=left.token_weights,
        stories=("C2",),
        time_quality_ok=True,
    )

    pair = score_pair(left, right, graph=TenantGraph([left, right]))

    assert pair.total == 0
    assert pair.veto == "ambient_keys_only:signature:sig-a,user_agent:curl/8.1"


def test_weak_typed_artifact_does_not_suppress_strong_evidence():
    shared = {"signature:sig-a", "hash:abc123"}
    weights = {"signature:sig-a": 1, "hash:abc123": 3}
    left = PureObservation(key="left", tokens=frozenset(shared), token_weights=weights)
    right = PureObservation(key="right", tokens=frozenset(shared), token_weights=weights)

    pair = score_pair(left, right, graph=TenantGraph([left, right]))

    assert pair.total == 3
    assert pair.veto is None


def test_ambient_token_cannot_supply_an_l3_path():
    left = PureObservation(
        key="left",
        tokens=frozenset({"host:shared", "domain:tenant.local"}),
        token_weights={"host:shared": 2, "domain:tenant.local": 1},
        time_quality_ok=True,
    )
    middle = PureObservation(
        key="middle",
        tokens=frozenset({"domain:tenant.local", "user:bob"}),
        token_weights={"domain:tenant.local": 1, "user:bob": 2},
        time_quality_ok=True,
    )
    right = PureObservation(
        key="right",
        tokens=frozenset({"host:shared", "user:bob"}),
        token_weights={"host:shared": 2, "user:bob": 2},
        time_quality_ok=True,
    )

    pair = score_pair(left, right, graph=TenantGraph([left, middle, right]))

    assert pair.l1 == 2
    assert pair.l3 == 0
    assert pair.total == 2


def test_c2_roles_stay_mutually_exclusive():
    assert roles_conflict("c2:sliver", "c2:cobalt strike") is True
    assert roles_conflict("c2:sliver", "c2:sliver") is False


def test_canonical_account_identity_and_ambient_policy():
    assert normalize_account_identity(r"DOMAIN\Administrator") == "administrator"
    assert normalize_account_identity("Administrator@domain.example") == "administrator"
    assert is_ambient_account("Administrator@domain.example") is True
    assert account_evidence_state("S-1-5-18") == "ambient"
    assert account_evidence_state("WORKSTATION01$") == "machine"
    assert account_evidence_state("alice") == "ordinary"


def test_host_plus_administrator_has_one_positive_family():
    result = classify_evidence_families(
        ("host:win-dc-974", "user:administrator"),
        token_weights={"host:win-dc-974": 2, "user:administrator": 1},
    )
    assert result.positive_families == (EvidenceFamily.ASSET,)
    assert result.positive_family_count == 1


def test_weight_one_tenant_domain_is_not_positive_asset_evidence():
    result = classify_evidence_families(
        ("domain:attackrange.local",),
        token_weights={"domain:attackrange.local": 1},
    )
    assert result.positive_family_count == 0
    assert result.ambient_tokens == ("domain:attackrange.local",)


def test_private_ip_without_resolution_is_not_positive():
    result = classify_evidence_families(
        ("ip:192.168.12.46",),
        token_weights={"ip:192.168.12.46": 2},
    )
    assert EvidenceFamily.NETWORK not in result.positive_families
    assert result.unresolved_tokens == ("ip:192.168.12.46",)


def test_process_guid_outweighs_process_name():
    guid = classify_evidence_families(
        ("process_guid:host|abc",),
        token_weights={"process_guid:host|abc": 3},
    )
    name = classify_evidence_families(
        ("process:powershell.exe",),
        token_weights={"process:powershell.exe": 2},
    )
    assert guid.family_weights[EvidenceFamily.PROCESS] > name.family_weights[EvidenceFamily.PROCESS]
