"""Unit tests for Tier-2 Investigate IP pivot helpers."""

from __future__ import annotations

from types import SimpleNamespace
from uuid import uuid4

from app.services.tier2_ip_pivot import (
    TIER2_RUNBOOK_STEPS,
    extract_alert_ips,
    tier2_step_catalog,
)


def test_tier2_catalog_has_five_ordered_steps():
    catalog = tier2_step_catalog()
    assert len(catalog) == 5
    assert catalog[0]["action_name"] == "tier2_extract_ips"
    assert catalog[-1]["action_name"] == "tier2_case_report"
    assert len(TIER2_RUNBOOK_STEPS) == 5


def test_extract_prefers_llm_payload_dest_and_src():
    alert = SimpleNamespace(
        affected_ips=[],
        llm_payload={"src_ip": "203.0.113.10", "dest_ip": "10.0.0.5"},
        raw_event={},
        enrichment_data={},
        iocs=[],
    )
    ips = extract_alert_ips(alert)
    assert ips.src_ips == ["203.0.113.10"]
    assert ips.dest_ips == ["10.0.0.5"]


def test_extract_from_raw_event_aliases():
    alert = {
        "affected_ips": [],
        "llm_payload": None,
        "raw_event": {"src": "198.51.100.7", "dst_ip": "192.168.1.20"},
        "enrichment_data": {},
        "iocs": [{"type": "ip", "value": "192.168.1.20"}],
    }
    ips = extract_alert_ips(alert)
    assert "198.51.100.7" in ips.src_ips
    assert "192.168.1.20" in ips.dest_ips


def test_extract_skips_garbage():
    alert = SimpleNamespace(
        affected_ips=["none", "0.0.0.0", "not-an-ip"],
        llm_payload={"dest_ip": "-"},
        raw_event={},
        enrichment_data={},
        iocs=[],
    )
    ips = extract_alert_ips(alert)
    assert ips.src_ips == []
    assert ips.dest_ips == []


def test_extract_affected_ips_as_fallback_src():
    alert = SimpleNamespace(
        id=uuid4(),
        affected_ips=["10.1.2.3"],
        llm_payload={},
        raw_event={},
        enrichment_data={},
        iocs=[],
    )
    ips = extract_alert_ips(alert)
    assert ips.src_ips == ["10.1.2.3"]


def test_extract_walks_nested_alert_fields():
    """Splunk web notables nest attacker IPs under llm_payload.alert_fields."""
    alert = SimpleNamespace(
        affected_ips=[],
        llm_payload={
            "alert_fields": {"src": "78.38.153.140", "dest": "172.16.10.20"},
        },
        raw_event={},
        enrichment_data={},
        iocs=[],
    )
    ips = extract_alert_ips(alert)
    assert ips.src_ips == ["78.38.153.140"]
    assert ips.dest_ips == ["172.16.10.20"]
