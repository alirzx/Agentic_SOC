from app._vendor.correlation_core import (
    EvidenceFamily,
    account_evidence_state,
    classify_evidence_families,
    is_ambient_account,
    normalize_account_identity,
)


def test_account_identity_policy() -> None:
    assert normalize_account_identity(r"DOMAIN\Administrator") == "administrator"
    assert normalize_account_identity("Administrator@domain.example") == "administrator"
    assert is_ambient_account("Administrator@domain.example") is True
    assert account_evidence_state("S-1-5-18") == "ambient"
    assert account_evidence_state("WORKSTATION01$") == "machine"
    assert account_evidence_state("alice") == "ordinary"


def test_family_policy() -> None:
    host_plus_admin = classify_evidence_families(
        ("host:win-dc-974", "user:administrator"),
        token_weights={"host:win-dc-974": 2, "user:administrator": 1},
    )
    assert host_plus_admin.positive_families == (EvidenceFamily.ASSET,)

    tenant_domain = classify_evidence_families(
        ("domain:attackrange.local",),
        token_weights={"domain:attackrange.local": 1},
    )
    assert tenant_domain.positive_family_count == 0
    assert tenant_domain.ambient_tokens == ("domain:attackrange.local",)

    private_ip = classify_evidence_families(
        ("ip:192.168.12.46",),
        token_weights={"ip:192.168.12.46": 2},
    )
    assert EvidenceFamily.NETWORK not in private_ip.positive_families
