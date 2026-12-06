"""Tests for Splunk SIEM inventory policy + normalisation."""

from __future__ import annotations

import pytest

from app.integrations.splunk.errors import SplunkQueryValidationError
from app.integrations.splunk.inventory import normalize_inventory_payload, summarize_inventory_for_prompt
from app.integrations.splunk.inventory_policy import (
    discovery_queries,
    is_inventory_spl_allowed,
    validate_inventory_spl,
)
from app.integrations.splunk.spl_policy import validate_spl_query


def test_inventory_allows_asset_lookup_and_tstats() -> None:
    assert is_inventory_spl_allowed("| inputlookup sai_asset_lookup | head 500")
    assert is_inventory_spl_allowed("| tstats count where index=* by index, source, sourcetype")
    assert is_inventory_spl_allowed("index=wineventlog | fieldsummary maxvals=20")
    assert is_inventory_spl_allowed("| from datamodel:Endpoint | head 0")
    assert is_inventory_spl_allowed("| rest /services/datamodel | fields title | head 200")


def test_inventory_rejects_writes() -> None:
    assert not is_inventory_spl_allowed("| inputlookup sai_asset_lookup | outputlookup evil")
    assert not is_inventory_spl_allowed("index=main | delete")
    with pytest.raises(SplunkQueryValidationError):
        validate_inventory_spl("index=* | map search=\"foo\"")


def test_investigate_policy_still_blocks_inputlookup() -> None:
    with pytest.raises(SplunkQueryValidationError):
        validate_spl_query(
            "| inputlookup sai_asset_lookup",
            max_length=2000,
            max_window_minutes=1440,
            earliest="-24h",
            latest="now",
            max_events=50,
            max_events_cap=100,
        )


def test_investigate_allows_tstats_and_fieldsummary() -> None:
    validate_spl_query(
        "| tstats count where index=wineventlog by host",
        max_length=2000,
        max_window_minutes=1440,
        earliest="-24h",
        latest="now",
        max_events=50,
        max_events_cap=100,
    )
    validate_spl_query(
        "index=wineventlog host=dc01 | fieldsummary maxvals=10",
        max_length=2000,
        max_window_minutes=1440,
        earliest="-6h",
        latest="now",
        max_events=50,
        max_events_cap=100,
    )


def test_normalize_inventory_payload() -> None:
    inv = normalize_inventory_payload(
        tstats_rows=[
            {"index": "wineventlog", "sourcetype": "WinEventLog:Security", "source": "WinEventLog", "count": "10"},
            {"index": "wineventlog", "sourcetype": "WinEventLog:System", "source": "WinEventLog", "count": "5"},
            {"index": "firewall", "sourcetype": "pan:traffic", "count": "100"},
        ],
        asset_rows=[{"ip": "10.0.0.1", "nt_host": "dc01", "owner": "infra"}],
        datamodel_rows=[{"title": "Endpoint"}, {"title": "Authentication"}],
        fieldsummary_by_index={"wineventlog": [{"field": "user"}, {"field": "dest"}, {"field": "_raw"}]},
    )
    assert inv["indexes"][0]["name"] == "firewall"
    assert "WinEventLog:Security" in next(i["sourcetypes"] for i in inv["indexes"] if i["name"] == "wineventlog")
    assert inv["assets"][0]["nt_host"] == "dc01"
    assert "Endpoint" in inv["datamodels"]
    assert "user" in inv["fields_by_index"]["wineventlog"]
    assert "_raw" not in inv["fields_by_index"]["wineventlog"]


def test_summarize_inventory_for_prompt_mentions_indexes() -> None:
    text = summarize_inventory_for_prompt(
        {
            "indexes": [{"name": "wineventlog", "sourcetypes": ["WinEventLog:Security"], "count": 9}],
            "datamodels": ["Endpoint"],
            "assets": [],
            "fields_by_index": {"wineventlog": ["user", "dest"]},
            "refreshed_at": "2026-01-01T00:00:00Z",
        }
    )
    assert "wineventlog" in text
    assert "Endpoint" in text
    assert "SIEM STRUCTURE" in text


def test_discovery_queries_include_fieldsummary_for_top_indexes() -> None:
    queries = discovery_queries(top_indexes=["wineventlog", "firewall"], max_fieldsummary=2)
    purposes = [p for p, _ in queries]
    assert purposes.count("fieldsummary") == 2
    assert any("index=wineventlog" in spl for _, spl in queries)
