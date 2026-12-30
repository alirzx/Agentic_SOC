"""API-side campaign case helpers (funnel backfill)."""

from __future__ import annotations

from app.services.campaign_case import (
    campaign_case_title,
    campaign_entities,
    infer_attack_theme,
    primary_campaign_key,
)


def test_infer_c2_theme():
    assert infer_attack_theme(title="Cobalt Strike C2 callback") == "command-and-control"


def test_title_is_campaign_narrative():
    title = campaign_case_title(
        "lateral-movement",
        [("host", "WKSTN-22")],
        linked_alert_count=3,
    )
    assert "lateral" in title.lower()
    assert "campaign" in title.lower()
    assert "WKSTN-22" in title


def test_solo_title_is_incident():
    title = campaign_case_title("privilege-escalation", [], linked_alert_count=1)
    assert "incident" in title.lower()
    assert "campaign" not in title.lower()


def test_primary_key_stable():
    assert primary_campaign_key("impact", [("host", "FILE-01")]) == "impact|host:FILE-01"


def test_campaign_ip_display_and_key_are_canonical():
    entities = campaign_entities({"src_ip": "::ffff:0a01:0203", "affected_ips": "10.1.2.3/32", "dst_ip": "unknown"})
    assert entities == [("ip", "10.1.2.3")]
    assert primary_campaign_key("theme", entities) == "theme|ip:10.1.2.3"
    assert campaign_entities({"affected_ips": [{"ip": "127.0.0.1"}, "not-an-address"]}) == []
