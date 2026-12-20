"""Role assignment and the C2 merge veto (doc §5.2)."""

from __future__ import annotations

from app.normalizer.roles import assign_role, roles_conflict


def test_catalog_role_precedes_legacy_regex():
    role = assign_role(
        rule_name="ESCU - Windows Possible Credential Dumping - Rule",
        catalog_role={"role_family": "impact", "role_detail": "ransomware"},
    )
    assert role == "impact:ransomware"


def test_catalog_c2_family_normalizes_once():
    role = assign_role(
        rule_name="Custom C2 Rule",
        catalog_role={"c2_family": "Cobalt Strike"},
    )
    assert role == "c2:cobalt strike"


def test_c2_tool_decides_the_role():
    role = assign_role(
        rule_name="ESCU - HTTP C2 Framework User Agent - Rule",
        alert_fields={"tool": "Havoc C2"},
    )
    assert role == "c2:havoc c2"


def test_catalog_mitre_technique_role_resolves_exactly():
    role = assign_role(
        rule_name="Custom rule",
        techniques=["T1021.002"],
        mitre_technique_roles={"T1021.002": ("lateral_movement:smb_share",)},
        mitre_tactic_roles={"lateral-movement": "lateral_movement"},
    )
    assert role == "lateral_movement:smb_share"


def test_catalog_mitre_tactic_role_resolves_when_technique_is_unknown():
    role = assign_role(
        rule_name="Custom rule",
        techniques=["T9999.999"],
        mitre_tactic_roles={"TA0011": "command_and_control", "command-and-control": "command_and_control", "execution": "execution"},
        mitre_tactics=["TA0011"],
    )
    assert role == "command_and_control"


def test_catalog_multi_tactic_technique_refuses_guessing():
    role = assign_role(
        rule_name="Custom rule",
        techniques=["T1112"],
        mitre_technique_roles={
            "T1112": ("persistence", "defense_evasion"),
        },
    )
    assert role == "general:intrusion"


def test_catalog_tactic_external_id_resolves_role():
    role = assign_role(
        rule_name="Custom rule",
        mitre_tactics=["TA0011"],
        mitre_tactic_roles={"TA0011": "command_and_control"},
    )
    assert role == "command_and_control"


def test_catalog_multiple_techniques_refuse_conflicting_roles():
    role = assign_role(
        rule_name="Custom rule",
        techniques=["T1572", "T1112"],
        mitre_technique_roles={
            "T1572": ("command_and_control",),
            "T1112": ("persistence", "defense_evasion"),
        },
    )
    assert role == "general:intrusion"


def test_catalog_multiple_techniques_share_one_unambiguous_role():
    role = assign_role(
        rule_name="ESCU - Disable Registry Tool - Rule",
        techniques=["T1112", "T1685"],
        mitre_technique_roles={
            "T1112": ("persistence", "defense_evasion:impair_defenses"),
            "T1685": ("defense_evasion:impair_defenses",),
        },
    )
    assert role == "defense_evasion:impair_defenses"


def test_catalog_tactic_disambiguates_multi_tactic_technique():
    role = assign_role(
        rule_name="Custom rule",
        techniques=["T1112"],
        mitre_tactics=["TA0003"],
        mitre_technique_roles={
            "T1112": ("persistence", "defense_evasion"),
        },
        mitre_tactic_roles={"TA0003": "persistence"},
    )
    assert role == "persistence"


def test_catalog_subtechnique_resolves_parent_role():
    role = assign_role(
        rule_name="Custom rule",
        techniques=["T1059.001"],
        mitre_technique_roles={"T1059": ("execution:powershell",)},
    )
    assert role == "execution:powershell"


def test_operator_override_wins():
    role = assign_role(
        rule_name="ESCU - Windows Possible Credential Dumping - Rule",
        rule_overrides={"ESCU - Windows Possible Credential Dumping - Rule": "impact:ransomware"},
    )
    assert role == "impact:ransomware"


def test_distinct_c2_frameworks_conflict():
    assert roles_conflict("c2:sliver", "c2:cobalt strike") is True


def test_same_framework_does_not_conflict():
    assert roles_conflict("c2:sliver", "c2:sliver") is False


def test_unrelated_roles_never_conflict():
    assert roles_conflict("credential_access:lsass", "lateral_movement:smb_share") is False
    assert roles_conflict(None, "c2:sliver") is False
