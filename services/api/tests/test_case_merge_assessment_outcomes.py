from __future__ import annotations

from app.services.case_merge.assessment import (
    classify_tkg_readiness,
    tkg_unavailable_message,
)


def test_tkg_readiness_classifies_a_reachable_empty_graph():
    status, message = classify_tkg_readiness(
        {
            "ready": False,
            "checks": [{"id": "graph", "ok": False, "detail": "0 entities / 0 facts"}],
            "counts": {"nodes": 0, "edges": 0},
        }
    )
    assert status == "tkg_graph_empty"
    assert "no graph entities" in message


def test_tkg_readiness_distinguishes_transport_or_kb_failures():
    status, message = classify_tkg_readiness(
        {
            "ready": False,
            "checks": [],
            "counts": {},
            "error": "tkg_unreachable",
        }
    )
    assert status == "tkg_unavailable"
    assert "tkg_unreachable" in message


def test_tkg_unconfigured_messages_name_the_missing_contract():
    assert "binding" in tkg_unavailable_message("tkg_binding_not_configured").lower()
    assert "reader credential" in tkg_unavailable_message("binding_credential_unavailable").lower()
    assert "origin" in tkg_unavailable_message("instance_origin_invalid").lower()


def test_generic_shared_entities_are_not_graph_evidence():
    from app.services.case_merge.assessment import graph_evidence_entities

    assert graph_evidence_entities(
        [{"kind": "user", "value": "unknown"}, {"kind": "process", "value": "whoami.exe"}]
    ) == [{"kind": "process", "value": "whoami.exe"}]


def test_host_only_overlap_is_not_graph_evidence():
    from app.services.case_merge.assessment import graph_evidence_entities

    assert graph_evidence_entities([{"kind": "host", "value": "win-dc-974.attackrange.local"}]) == []
