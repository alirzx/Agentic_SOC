import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from app.services import splunk_enrichment
from app.services.splunk_enrichment import build_llm_payload
from app.services.splunk_notable import _unwrap_splunk_stash


@pytest.mark.asyncio
async def test_fetch_rule_details_prefers_pipeline_search_field(monkeypatch):
    async def _fake_get(_client, _base_url, path, params=None):
        _ = params
        if "/saved/searches/" in path:
            return {
                "entry": [{
                    "content": {
                        "search": "`sysmon` EventCode=17",
                        "qualifiedSearch": "search `sysmon` EventCode=17",
                    },
                }],
            }
        return {"entry": []}

    monkeypatch.setattr(splunk_enrichment, "_splunk_get", _fake_get)

    details = await splunk_enrichment.fetch_rule_details(
        "https://splunk.test:8089",
        {"Authorization": "Basic test"},
        "ESCU - Windows Suspicious C2 Named Pipe - Rule",
        False,
    )

    assert details["spl"] == "`sysmon` EventCode=17"


def test_splunk_rule_refresh_detects_missing_live_spl():
    assert splunk_enrichment._needs_splunk_rule_refresh({
        "rule": {"spl": None, "title_template": "Resolved title"},
        "alert_fields": {"process_name": "Discord.exe"},
    })
    assert not splunk_enrichment._needs_splunk_rule_refresh({
        "rule": {"spl": "`sysmon` | stats count by dest"},
        "alert_fields": {"process_name": "Discord.exe"},
    })



@pytest.mark.asyncio
async def test_enrich_does_not_fetch_live_rule_details_and_sends_scope(monkeypatch):
    """Simple/custom enrichment must not hit Splunk REST per alert.

    The canonical connector request carries tenant/connector/rule scope so
    the connectors service resolves the rule through its tenant-scoped
    cache; ``fetch_rule_details`` stays available for explicit live use
    only and is never invoked here.
    """
    tenant_id = uuid.uuid4()
    connector_id = uuid.uuid4()
    alert_id = uuid.uuid4()

    alert_row = SimpleNamespace(
        id=alert_id,
        tenant_id=tenant_id,
        connector_id=connector_id,
        connector_type="splunk",
        llm_payload=None,
        raw_event={
            "search_name": "ESCU - Windows Suspicious C2 Named Pipe - Rule",
            "process_name": "Discord.exe",
        },
        rule_name="ESCU - Windows Suspicious C2 Named Pipe - Rule",
        title="ESCU - Windows Suspicious C2 Named Pipe - Rule",
        created_at=None,
        event_time=None,
        priority=50,
        severity="medium",
        mitre_techniques=[],
        affected_hosts=["win-dc-1"],
    )
    alert_result = SimpleNamespace(scalar_one_or_none=lambda: alert_row)
    posted: dict = {}

    class _Response:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return {
                "alert_fields": {"process_name": "Discord.exe"},
                "rule": {"spl": "`sysmon` | stats count"},
            }

    class _Client:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return None

        async def post(self, _url, json=None):  # noqa: A002 - mirrors httpx
            posted["url"] = _url
            posted["json"] = json
            return _Response()

    db = SimpleNamespace(
        execute=AsyncMock(return_value=alert_result),
        commit=AsyncMock(),
        rollback=AsyncMock(),
    )

    async def _forbidden_fetch_rule_details(*_args, **_kwargs):
        raise AssertionError("fetch_rule_details must not run during enrichment")

    monkeypatch.setattr(splunk_enrichment, "fetch_rule_details", _forbidden_fetch_rule_details)
    monkeypatch.setattr(splunk_enrichment.settings, "CONNECTORS_SERVICE_URL", "http://connectors.test")
    monkeypatch.setattr(splunk_enrichment.httpx, "AsyncClient", lambda **_kw: _Client())
    monkeypatch.setattr(splunk_enrichment, "record_event", AsyncMock())

    result = await splunk_enrichment.enrich_alert_llm_payload(
        db,
        alert_id=alert_id,
        tenant_id=tenant_id,
        connector_id=connector_id,
    )

    assert result["status"] == "ok"
    assert posted["json"]["tenant_id"] == str(tenant_id)
    assert posted["json"]["connector_id"] == str(connector_id)
    assert posted["json"]["rule_name"] == "ESCU - Windows Suspicious C2 Named Pipe - Rule"
    assert posted["json"]["query_mode"] == "custom"
    assert result["llm_payload"]["rule"]["spl"] == "`sysmon` | stats count"



def test_merge_connector_payload_preserves_live_rule_context_and_canonical_times():
    live_rule = {"title": "An instance of Discord.exe on win-dc-1", "title_template": "An instance of $process_name$ on $dest$", "description": "Known C2 named pipe activity", "description_template": "Known C2 named pipe activity for $dest$", "spl": "`sysmon` (EventCode=17 OR EventCode=18) | stats count by dest", "macro_definitions": [{"name": "sysmon", "category": "data_source", "definition": "index=* source=XmlWinEventLog", "is_active_filter": "no"}], "spl_caveat": "Saved-search definition fetched via REST; *_filter macros not applied.", "macro_definitions_caveat": "Definitions from conf-macros."}
    enriched = {"alert_id": "c3660937-4f2c-4cbe-bb3f-daaf66aa5b5f", "alert_time": "2026-12-06T16:00:00+00:00", "event_time": "2026-12-06T16:33:45+00:00", "event_time_source": "alert_time_fallback", "date_context": {"wday": "Saturday", "hour": 16, "is_business_hours": "no"}, "rule_name": "ESCU - Windows Suspicious C2 Named Pipe - Rule", "severity": "medium", "rule": live_rule, "alert_fields": {}, "annotations": {"mitre_attack": ["T1055"]}, "time_window": {"earliest": "2026-12-06T16:20:00+00:00", "latest": "2026-12-06T17:20:00+00:00", "search_time": None, "source": "notable_info"}, "_meta": {"mode": "enriched_from_api", "caveats": ["built_from_alert_fields"]}}
    canonical = {"alert_id": "c3660937-4f2c-4cbe-bb3f-daaf66aa5b5f", "alert_time": "2026-12-06T20:03:56+0330", "event_time": "2026-12-06T19:33:45+0330", "event_time_source": "first_event", "date_context": {"wday": "Sunday", "hour": 19, "is_business_hours": "no"}, "risk_score": 50, "rule": {"title": "raw resolved title", "title_template": "raw resolved title without tokens", "spl": None, "macro_definitions": []}, "alert_fields": {"count": 1, "process_name": "Discord.exe", "process_id": "7000", "signature_id": "17", "pipe_name": r"\mojo.7000"}, "time_window": {"earliest": "2026-12-06T19:50:00+0330", "latest": "2026-12-06T20:50:00+0330", "search_time": "2026-12-06T20:10:42+0330", "source": "notable_info"}, "_meta": {"mode": "simple", "caveats": ["simple_query_projection", "rule_spl_unavailable"]}}
    merged = splunk_enrichment._merge_connector_payload(enriched, canonical)
    assert merged["rule"] == live_rule
    assert merged["alert_fields"] == canonical["alert_fields"]
    assert merged["risk_score"] == 50
    assert merged["annotations"] == {"mitre_attack": ["T1055"]}
    assert merged["_meta"]["mode"] == "enriched_from_api"
    assert "rule_spl_unavailable" not in merged["_meta"]["caveats"]
    assert merged["alert_time"] == "2026-12-06T20:03:56+0330"
    assert merged["event_time"] == "2026-12-06T19:33:45+0330"
    assert merged["event_time_source"] == "first_event"
    assert merged["date_context"] == {"wday": "Sunday", "hour": 19, "is_business_hours": "no"}
    assert merged["time_window"] == {"earliest": "2026-12-06T19:50:00+0330", "latest": "2026-12-06T20:50:00+0330", "search_time": "2026-12-06T20:10:42+0330", "source": "notable_info"}
    assert merged is not enriched


def test_merge_connector_payload_keeps_spl_caveat_consistent():
    enriched = {
        "rule": {
            "spl": None,
            "spl_caveat": "Not available — rule definition could not be fetched from Splunk.",
            "macro_definitions": [],
        },
        "_meta": {"mode": "enriched_from_api", "caveats": ["rule_spl_unavailable"]},
    }
    canonical = {
        "rule": {
            "spl": "`sysmon` | stats count",
            "spl_caveat": "Saved-search definition fetched from the REST catalog.",
            "macro_definitions": [{"name": "sysmon"}],
        },
        "alert_fields": {"process_name": "Discord.exe"},
    }

    merged = splunk_enrichment._merge_connector_payload(enriched, canonical)

    assert merged["rule"]["spl"] == "`sysmon` | stats count"
    assert "not available" not in merged["rule"]["spl_caveat"].lower()
    assert "rule_spl_unavailable" not in merged["_meta"]["caveats"]


def test_build_llm_payload_normalizes_simple_query_annotations_to_arrays():
    raw = {
        "search_name": "ESCU - Windows Suspicious C2 Named Pipe - Rule",
        "annotations_data_source": "Sysmon EventID 17;Sysmon EventID 18",
        "annotations_mitre_attack": "T1021.002;T1055;T1559",
        "annotations_analytic_story": "APT37 Rustonotto and FadeStealer;BlackByte Ransomware;Cobalt Strike",
        "annotations_kill_chain_phases": "Exploitation;Installation",
    }
    alert = SimpleNamespace(
        id="c3660937-4f2c-4cbe-bb3f-daaf66aa5b5f",
        created_at=None,
        event_time=None,
        raw_event=raw,
        rule_name=raw["search_name"],
        title=raw["search_name"],
        priority=50,
        severity="medium",
        mitre_techniques=[],
        affected_hosts=["win-dc-1"],
    )

    payload = build_llm_payload(alert, {"spl": "`sysmon` EventCode=17", "caveats": []})

    assert payload["annotations"] == {
        "cve": None,
        "cis20": None,
        "nist": None,
        "type": None,
        "type_list": None,
        "data_source": ["Sysmon EventID 17", "Sysmon EventID 18"],
        "mitre_attack": ["T1021.002", "T1055", "T1559"],
        "analytic_story": ["APT37 Rustonotto and FadeStealer", "BlackByte Ransomware", "Cobalt Strike"],
        "kill_chain_phases": ["Exploitation", "Installation"],
    }


def test_build_llm_payload_excludes_fixed_host_and_network_fields():
    raw = {
        "search_name": "ESCU - Windows Suspicious C2 Named Pipe - Rule",
        "dvc": "win-dc-1",
        "dest": "win-dc-1",
        "dest_port": "445",
        "src": "10.0.0.5",
        "Image": r"C:\Users\Administrator\Discord.exe",
        "process_name": "Discord.exe",
        "signature": "PipeEvent (Pipe Created)",
        "signature_id": "17",
    }
    alert = SimpleNamespace(
        id="11111111-1111-1111-1111-111111111111",
        created_at=None,
        event_time=None,
        raw_event=raw,
        rule_name=raw["search_name"],
        title=raw["search_name"],
        priority=50,
        severity="medium",
        mitre_techniques=["T1055"],
        affected_hosts=["win-dc-1"],
    )

    payload = build_llm_payload(alert, {
        "spl": "`sysmon` EventCode=17",
        "description": "desc",
        "macros": [],
        "caveats": [],
    })

    fields = payload["alert_fields"]
    assert fields == {}
    assert set(payload["time_window"]) <= {"earliest", "latest", "search_time", "source"}
    assert set(payload["_meta"]) == {"mode", "caveats"}


def test_build_llm_payload_does_not_guess_alert_fields():
    raw = {
        "search_name": "ESCU - Windows Suspicious C2 Named Pipe - Rule",
        "dvc": "win-dc-1",
        "pipe_name": "\\\\mojo.7001",
        "process_name": "Discord.exe",
        "unknown_junk": "must-not-be-copied",
    }
    alert = SimpleNamespace(
        id="11111111-1111-1111-1111-111111111111",
        created_at=None,
        event_time=None,
        raw_event={"raw_data": '{"raw_event":{"search_name":"ESCU - Windows Suspicious C2 Named Pipe - Rule","dvc":"win-dc-1","pipe_name":"\\\\mojo.7001","process_name":"Discord.exe","unknown_junk":"must-not-be-copied"}}'},
        rule_name=raw["search_name"],
        title=raw["search_name"],
        priority=50,
        severity="medium",
        mitre_techniques=[],
        affected_hosts=["win-dc-1"],
    )

    payload = build_llm_payload(alert, {
        "spl": "`sysmon`",
        "caveats": [],
    })

    assert payload["alert_fields"] == {}


def test_build_llm_payload_preserves_canonical_existing_rule_and_alert_fields():
    existing = {
        "rule_name": "ESCU - Windows Suspicious C2 Named Pipe - Rule",
        "rule": {
            "title": "An instance of Discord.exe located in $process_path$",
            "title_template": "An instance of $process_name$ located in $process_path$",
            "description": "Known C2 named pipe",
            "description_template": "Known C2 named pipe",
            "spl": "`sysmon` | stats count",
            "macro_definitions": [{"name": "sysmon", "definition": "index=*"}],
        },
        "alert_fields": {"process_id": "7000", "signature_id": "17"},
        "time_window": {"earliest": "2026-12-06T16:20:00+00:00", "latest": "2026-12-06T17:20:00+00:00", "search_time": None, "source": "notable_info"},
        "annotations": {"mitre_attack": ["T1055"]},
    }
    alert = SimpleNamespace(
        id="11111111-1111-1111-1111-111111111111",
        created_at=None,
        event_time=None,
        raw_event={"search_name": "ESCU - Windows Suspicious C2 Named Pipe - Rule", "process_id": "7000", "signature_id": "17"},
        llm_payload=existing,
        rule_name="ESCU - Windows Suspicious C2 Named Pipe - Rule",
        title="ESCU - Windows Suspicious C2 Named Pipe - Rule",
        priority=50,
        severity="medium",
        mitre_techniques=[],
        affected_hosts=["win-dc-1"],
    )

    payload = build_llm_payload(alert, {
        "spl": "`sysmon` | stats count",
        "title_template": "An instance of $process_name$ located in $process_path$",
        "description_template": "Known C2 named pipe",
        "macros": [{"name": "sysmon", "definition": "index=*"}],
    })

    assert payload["rule"]["title_template"].startswith("An instance")
    assert payload["rule"]["spl"] == "`sysmon` | stats count"
    assert payload["rule"]["macro_definitions"][0]["name"] == "sysmon"
    assert payload["alert_fields"] == {"process_id": "7000", "signature_id": "17"}
    assert set(payload["time_window"]) <= {"earliest", "latest", "search_time", "source"}
    assert set(payload["_meta"]) == {"mode", "caveats"}


def test_build_llm_payload_prefers_live_rule_templates_over_expanded_stale_values():
    existing = {
        "rule_name": "ESCU - Windows Suspicious C2 Named Pipe - Rule",
        "rule": {
            "title": "An old resolved title",
            "title_template": "An old resolved title",
            "description": "A stale description",
            "description_template": "A stale description",
            "spl": None,
            "macro_definitions": [],
        },
        "alert_fields": {"process_name": "Discord.exe"},
    }
    raw = {
        "search_name": existing["rule_name"],
        "process_name": "Discord.exe",
        "process_path": r"C:\Users\Administrator\Discord.exe",
        "dest": "win-dc-1",
        "pipe_name": r"\mojo.7000",
    }
    alert = SimpleNamespace(
        id="11111111-1111-1111-1111-111111111111",
        created_at=None,
        event_time=None,
        raw_event=raw,
        llm_payload=existing,
        rule_name=raw["search_name"],
        title=raw["search_name"],
        priority=50,
        severity="medium",
        mitre_techniques=["T1559"],
        affected_hosts=[raw["dest"]],
    )
    title_template = (
        "An instance of $process_name$ located in $process_path$ was identified on "
        "endpoint $dest$ accessing $pipe_name$."
    )
    description_template = "Known C2 named pipe $pipe_name$ on $dest$."

    payload = build_llm_payload(alert, {
        "spl": "`sysmon` (EventCode=17 OR EventCode=18)",
        "title_template": title_template,
        "description_template": description_template,
        "description": "Saved-search description",
        "macros": [{"name": "sysmon", "definition": "index=*"}],
        "caveats": [],
    })

    assert payload["rule"]["title_template"] == title_template
    assert payload["rule"]["title"] == (
        "An instance of Discord.exe located in C:\\Users\\Administrator\\Discord.exe "
        "was identified on endpoint win-dc-1 accessing \\mojo.7000."
    )
    assert payload["rule"]["description_template"] == description_template
    assert payload["rule"]["description"] == "Known C2 named pipe \\mojo.7000 on win-dc-1."
    assert payload["rule"]["spl"].startswith("`sysmon`")
    assert payload["rule"]["macro_definitions"][0]["name"] == "sysmon"


def test_unwraps_nested_ocsf_raw_data_stash():
    raw = {
        "raw_data": '{"raw_event":{"search_name":"ESCU - Test - Rule","count":"1","process_name":"Discord.exe"}}',
    }
    stash = _unwrap_splunk_stash(raw)

    assert stash["search_name"] == "ESCU - Test - Rule"
    assert stash["count"] == "1"
    assert stash["process_name"] == "Discord.exe"
