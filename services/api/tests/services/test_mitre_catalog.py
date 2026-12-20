from __future__ import annotations

from app.services.mitre_catalog import normalize_mitre_id, parent_technique_id


def test_normalizes_mitre_external_id() -> None:
    assert normalize_mitre_id("  t1558.003  ") == "T1558.003"
    assert normalize_mitre_id("ATT&CK: T1484.002") == "ATT&CK: T1484.002"


def test_parent_technique_id_only_for_subtechniques() -> None:
    assert parent_technique_id("T1558.003") == "T1558"
    assert parent_technique_id("T1558") is None
