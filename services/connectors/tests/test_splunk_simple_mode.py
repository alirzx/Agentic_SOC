"""Splunk query modes: simple projection, auto threshold, fallback, payload.

The Mission Control pipeline needs memory proportional to the notable window;
instances holding tens of thousands of notables get a memory error and ingest
nothing at all. These tests pin the behaviour of the alternatives:

* ``pipeline`` (default) — unchanged for every existing connector instance.
* ``simple`` — the low-memory projection, with the LLM payload built in Python.
* ``auto`` — a cheap count decides, and a failed count never downgrades.
* ``fallback_to_simple_on_failure`` — opt-in, and the reason is recorded.

The connector's HTTP layer is stubbed rather than mocked at the httpx level:
what needs pinning is the mode decision and the provenance it produces, not the
shape of Splunk's REST responses (covered by ``test_splunk_connector.py``).
"""

from __future__ import annotations

import pytest
from app.connectors.splunk import (
    _ALERT_FIELD_EXCLUDE_RE,
    _DEFAULT_NOTABLE_SPL,
    _SIMPLE_NOTABLE_SPL,
    SplunkConnector,
    _is_platform_default_spl,
)

BASE = "https://splunk.test:8089"

_SIMPLE_ROW = {
    "_time": "1793091032",
    "source": "ESCU - Access LSASS Memory for Dump Creation - Rule",
    "search_name": "ESCU - Access LSASS Memory for Dump Creation - Rule",
    "severity": "medium",
    "host": "win-dc-807",
    "dvc": "win-dc-807.attackrange.local",
    "dest_port": "445",
    "source_guid": "5bca1049-61ea-4e08-b0e1-321eb738d6f9",
    "source_event_id": "5bca1049-61ea-4e08-b0e1-321eb738d6f9@@notable@@time1793091032",
    "_cd": "123:456",
    "_raw": 'firstTime="2026-10-27T12:20:21", process_name="lsass.exe",',
    "firstTime": "2026-10-27T12:20:21",
    "annotations_mitre_attack": ["T1003.001"],
}


class _Stub(SplunkConnector):
    """Connector with the transport replaced by a scriptable recorder."""

    def __init__(self, **kw) -> None:
        super().__init__(base_url=BASE, token="tok", **kw)
        self.searches: list[str] = []
        self.pipeline_calls = 0
        self.pipeline_error: Exception | None = None
        self.count: int | None = 0
        self.count_error: Exception | None = None
        self.rule_context: dict | None = None
        self.enrichment_calls = 0

    async def _run_adhoc(self, client, search, earliest, *, oneshot):  # noqa: ANN001
        normalised = " ".join(search.split())
        self.searches.append(normalised)
        if "| stats count" in normalised:
            if self.count_error is not None:
                raise self.count_error
            return [{"count": str(self.count)}]
        return [dict(_SIMPLE_ROW)]

    async def _fetch_pipeline(self, client, earliest):  # noqa: ANN001
        self.pipeline_calls += 1
        if self.pipeline_error is not None:
            raise self.pipeline_error
        return [
            {
                "_time": "1793091032",
                "search_name": "Rule A",
                "severity": "high",
                "llm_payload": '{"rule": {"title": "Rule A"}, "_meta": {"mode": "pipeline"}}',
            }
        ]

    async def _attach_rule_context(self, client, rows):  # noqa: ANN001
        self.enrichment_calls += 1
        if self.rule_context:
            for row in rows:
                row["_rule_context"] = dict(self.rule_context)


def _conn(**kw) -> _Stub:
    return _Stub(**kw)


# ─── Mode defaults ───────────────────────────────────────────────────────────


def test_default_mode_is_pipeline_and_does_not_touch_the_simple_query():
    conn = _conn()
    assert conn._query_mode == "pipeline"
    assert conn._fallback_to_simple is False


def test_unknown_mode_falls_back_to_pipeline():
    conn = _conn(query_mode="turbo")
    assert conn._query_mode == "pipeline"


def test_bad_threshold_falls_back_to_the_shipped_default():
    conn = _conn(pipeline_max_notables="not-a-number")
    assert conn._pipeline_max_notables == 20_000


# ─── Mode selection ──────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_pipeline_mode_runs_the_mission_control_pipeline():
    conn = _conn()
    rows = await conn._fetch_rows(None, "-1h")
    assert conn.pipeline_calls == 1
    assert len(rows) == 1
    assert conn._poll_provenance["query_mode"] == "pipeline"
    assert conn._poll_provenance["llm_payload_source"] == "query"
    assert conn.searches == []


@pytest.mark.asyncio
async def test_simple_mode_issues_the_projection_and_records_provenance():
    conn = _conn(query_mode="simple")
    rows = await conn._fetch_rows(None, "-1h")

    assert conn.pipeline_calls == 0
    assert conn.searches == [" ".join(_SIMPLE_NOTABLE_SPL.split())]
    assert rows, "simple mode must still return rows"
    assert conn.enrichment_calls == 1

    provenance = conn._poll_provenance
    assert provenance["query_mode"] == "simple"
    assert provenance["reason"] == "operator_configured"
    assert provenance["llm_payload_source"] == "code"
    assert "simple_query_projection" in provenance["caveats"]


@pytest.mark.asyncio
async def test_auto_mode_above_threshold_switches_to_simple():
    conn = _conn(query_mode="auto", pipeline_max_notables=20_000)
    conn.count = 24_310
    await conn._fetch_rows(None, "-1h")

    assert conn.pipeline_calls == 0
    assert any("stats count" in search for search in conn.searches)
    assert conn._poll_provenance["query_mode"] == "simple"
    assert conn._poll_provenance["reason"] == "volume_above_threshold"
    assert conn._poll_provenance["notable_volume"] == 24_310
    assert conn._poll_provenance["threshold"] == 20_000


@pytest.mark.asyncio
async def test_auto_mode_generated_simple_query_reuses_full_query_index():
    custom_search = _DEFAULT_NOTABLE_SPL.replace(
        "search index=notable",
        "search index=agentic_notable",
        1,
    )
    conn = _conn(
        query_mode="auto",
        custom_search=custom_search,
        pipeline_max_notables=20_000,
    )
    conn.count = 24_310

    await conn._fetch_rows(None, "-1h")

    assert conn.pipeline_calls == 0
    assert "search index=agentic_notable | table _time _raw" in conn.searches
    assert conn._poll_provenance["query_mode"] == "simple"


@pytest.mark.asyncio
async def test_auto_mode_below_threshold_keeps_the_pipeline():
    conn = _conn(query_mode="auto", pipeline_max_notables=20_000)
    conn.count = 42
    await conn._fetch_rows(None, "-1h")

    assert conn.pipeline_calls == 1
    assert conn._poll_provenance["query_mode"] == "pipeline"
    assert conn._poll_provenance["reason"] == "auto_below_threshold"


@pytest.mark.asyncio
async def test_auto_mode_keeps_the_pipeline_when_the_count_is_unavailable():
    """A restricted count search must not silently downgrade ingestion."""
    conn = _conn(query_mode="auto")
    conn.count_error = RuntimeError("403 Forbidden")
    await conn._fetch_rows(None, "-1h")

    assert conn.pipeline_calls == 1
    assert conn._poll_provenance["query_mode"] == "pipeline"


# ─── Failure fallback ────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_pipeline_failure_raises_by_default():
    conn = _conn()
    conn.pipeline_error = RuntimeError("Failed to execute search: out of memory")
    with pytest.raises(RuntimeError, match="out of memory"):
        await conn._fetch_rows(None, "-1h")


@pytest.mark.asyncio
async def test_fallback_records_why_it_used_the_simple_query():
    conn = _conn(fallback_to_simple_on_failure=True)
    conn.pipeline_error = RuntimeError("Failed to execute search: out of memory")
    rows = await conn._fetch_rows(None, "-1h")

    assert rows
    provenance = conn._poll_provenance
    assert provenance["query_mode"] == "simple"
    assert provenance["reason"] == "pipeline_failed"
    assert provenance["fallback_from"] == "pipeline"
    assert "out of memory" in provenance["fallback_error"]


@pytest.mark.asyncio
async def test_auto_mode_falls_back_to_simple_when_full_pipeline_fails():
    conn = _conn(
        query_mode="auto",
        pipeline_max_notables=20_000,
        fallback_to_simple_on_failure=True,
    )
    conn.count = 42
    conn.pipeline_error = RuntimeError("Failed to execute search: out of memory")

    rows = await conn._fetch_rows(None, "-1h")

    assert rows
    assert conn.pipeline_calls == 1
    assert conn.searches.count(" ".join(_SIMPLE_NOTABLE_SPL.split())) == 1
    assert conn._poll_provenance == {
        "source": "splunk",
        "query_mode": "simple",
        "reason": "pipeline_failed",
        "notable_volume": None,
        "threshold": 20_000,
        "llm_payload_source": "code",
        "caveats": ["simple_query_projection"],
        "fallback_from": "pipeline",
        "fallback_error": "RuntimeError: Failed to execute search: out of memory",
    }


@pytest.mark.asyncio
async def test_pipeline_failure_generated_simple_query_reuses_full_query_index():
    custom_search = _DEFAULT_NOTABLE_SPL.replace(
        "search index=notable",
        "search index=agentic_notable",
        1,
    )
    conn = _conn(
        custom_search=custom_search,
        fallback_to_simple_on_failure=True,
    )
    conn.pipeline_error = RuntimeError("out of memory")

    await conn._fetch_rows(None, "-1h")

    assert conn.searches == ["search index=agentic_notable | table _time _raw"]
    assert conn._poll_provenance["reason"] == "pipeline_failed"


# ─── Custom SPL is sacred ────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_operator_custom_spl_is_never_replaced_by_simple_mode():
    conn = _conn(query_mode="simple", custom_search="search index=main | head 5")
    await conn._fetch_rows(None, "-1h")

    assert conn.searches == ["search index=main | head 5"]
    assert conn._poll_provenance["query_mode"] == "custom"


@pytest.mark.asyncio
async def test_operator_custom_spl_attaches_rule_context_before_payload_build():
    conn = _conn(query_mode="simple", custom_search="search index=main | head 5")
    conn.rule_context = {
        "search_name": _SIMPLE_ROW["search_name"],
        "spl": "`sysmon` EventCode=17 | stats count by dest process_name",
        "title_template": "process $process_name$ on $dest$",
        "description_template": "Known named-pipe activity",
        "macros": [{
            "name": "sysmon",
            "category": "data_source",
            "definition": "index=* source=XmlWinEventLog",
            "is_active_filter": "no",
        }],
    }

    rows = await conn._fetch_rows(None, "-1h")
    event = conn.normalize(rows[0])

    assert conn.searches == ["search index=main | head 5"]
    assert conn.enrichment_calls == 1
    assert conn._poll_provenance["llm_payload_source"] == "code"
    assert event["raw_event"]["llm_payload"]["rule"]["spl"] == conn.rule_context["spl"]
    assert event["raw_event"]["llm_payload"]["rule"]["title_template"] == conn.rule_context["title_template"]
    assert event["raw_event"]["llm_payload"]["rule"]["macro_definitions"] == conn.rule_context["macros"]


def test_platform_default_spl_counts_as_replaceable():
    """The schema pre-fills ``custom_search`` with the pipeline — that is not
    operator work, so ``query_mode`` must still be able to take effect."""
    assert _is_platform_default_spl(_DEFAULT_NOTABLE_SPL)
    assert _is_platform_default_spl("  " + _DEFAULT_NOTABLE_SPL.replace("\n", " ") + "  ")
    assert _is_platform_default_spl(
        _DEFAULT_NOTABLE_SPL.replace("index=notable", "index=agentic_notable", 1)
    )
    assert not _is_platform_default_spl("search index=main | head 5")


@pytest.mark.asyncio
async def test_full_pipeline_uses_the_index_from_managed_custom_search():
    custom_search = _DEFAULT_NOTABLE_SPL.replace(
        "index=notable",
        "index=agentic_notable",
        1,
    )
    conn = _conn(custom_search=custom_search)

    await SplunkConnector._fetch_pipeline(conn, None, "-1h")

    assert conn.searches[0].startswith("search index=agentic_notable ")
    assert "search index=notable" not in conn.searches[0]


@pytest.mark.asyncio
async def test_simple_mode_applies_even_when_custom_search_holds_the_default():
    conn = _conn(query_mode="simple", custom_search=_DEFAULT_NOTABLE_SPL)
    await conn._fetch_rows(None, "-1h")
    assert conn.pipeline_calls == 0
    assert " ".join(_SIMPLE_NOTABLE_SPL.split()) in conn.searches


@pytest.mark.asyncio
async def test_simple_mode_applies_even_after_ui_persists_its_canonical_spl():
    conn = _conn(query_mode="simple", custom_search=_SIMPLE_NOTABLE_SPL)

    rows = await conn._fetch_rows(None, "-1h")

    assert rows
    assert conn.pipeline_calls == 0
    assert conn.searches == [" ".join(_SIMPLE_NOTABLE_SPL.split())]
    assert conn._poll_provenance["query_mode"] == "simple"
    assert conn._poll_provenance["reason"] == "operator_configured"


# ─── Python payload builder ──────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_splunk_query_default_endpoint_returns_canonical_mode_spls():
    from app.api.router import get_splunk_query_default

    simple = await get_splunk_query_default("simple")
    pipeline = await get_splunk_query_default("pipeline")

    assert simple["custom_search"].startswith("search index=notable")
    assert "mission_control" not in simple["custom_search"]
    assert pipeline["custom_search"].startswith("search index=notable")
    assert "llm_payload=json_object" in pipeline["custom_search"]


def test_payload_builder_marks_what_it_could_not_recover():
    conn = _conn(query_mode="simple")
    payload = conn._build_llm_payload(dict(_SIMPLE_ROW))

    assert payload["rule"]["title"] is None
    assert payload["rule"]["spl"] is None
    assert payload["annotations"]["mitre_attack"] == ["T1003.001"]
    assert payload["event_time_source"] == "first_event"
    assert payload["detected_at"] == payload["alert_time"]
    assert payload["detected_at_source"] == "scheduled_search"
    assert payload["_meta"]["mode"] == "simple"

    caveats = payload["_meta"]["caveats"]
    assert "rule_spl_unavailable" in caveats
    assert "time_window_unavailable" in caveats
    assert "simple_query_projection" in caveats


def test_payload_builder_matches_pipeline_alert_id_fallbacks():
    conn = _conn(query_mode="simple")

    payload = conn._build_llm_payload({
        "orig_sid": "c3660937-4f2c-4cbe-bb3f-daaf66aa5b5f",
        "orig_rid": "notable",
        "search_name": "Rule A",
    })

    assert payload["alert_id"] == "c3660937-4f2c-4cbe-bb3f-daaf66aa5b5f@@notable"


def test_payload_builder_canonicalizes_only_known_numeric_evidence_fields():
    conn = _conn(query_mode="simple")
    row = dict(_SIMPLE_ROW)
    row.update({
        "risk_score": "50",
        "count": "1",
        "process_id": "7000",
        "parent_process_id": "6000",
        "signature_id": "17",
        "process_name": "Discord.exe",
    })

    payload = conn._build_llm_payload(row)

    assert payload["risk_score"] == 50
    assert payload["finding_count"] == 1
    assert payload["alert_fields"]["count"] == 1
    assert payload["alert_fields"]["process_id"] == "7000"
    assert payload["alert_fields"]["parent_process_id"] == "6000"
    assert payload["alert_fields"]["signature_id"] == "17"


def test_payload_builder_matches_full_payload_contract_for_raw_stash_row():
    conn = _conn(query_mode="simple")
    row = {
        "_time": "2026-12-06T21:10:56.000+0330",
        "orig_time": "1796578856",
        "search_name": "ESCU - Windows Suspicious C2 Named Pipe - Rule",
        "dvc": "win-dc-tcontreras-attack-range-356.attackrange.local",
        "dest": "win-dc-tcontreras-attack-range-356.attackrange.local",
        "entity": "win-dc-tcontreras-attack-range-356.attackrange.local",
        "entity_type": "system",
        "risk_score": "50.0",
        "process_id": "7000",
        "signature_id": "17",
        "source_guid": "c3660937-4f2c-4cbe-bb3f-daaf66aa5b5f",
        "firstTime": "2026-12-06T20:03:45",
        "lastTime": "2026-12-06T20:03:45",
        "info_min_time": "1796574000.000000000",
        "info_max_time": "1796577600.000000000",
        "info_search_time": "1796578842.446513000",
        "orig_rule_title": "An instance of Discord.exe was identified on endpoint $dest$.",
        "orig_rule_description": "The following analytic detects suspicious C2 named pipes.",
        "severity": "medium",
        "detection_type": "ebd",
        "security_domain": "endpoint",
        "_raw": 'process_name="Discord.exe", process_path="C:\\\\Discord.exe", pipe_name="\\\\mojo.7000",',
        "_rule_context": {
            "search_name": "ESCU - Windows Suspicious C2 Named Pipe - Rule",
            "spl": "`sysmon` | stats count by dest process_name pipe_name",
            "title_template": "An instance of $process_name$ on $dest$.",
            "description_template": "The following analytic detects suspicious C2 named pipes.",
            "macros": [{
                "name": "sysmon",
                "category": "data_source",
                "is_active_filter": "no",
                "definition": "index=* source=*Sysmon*",
                "description": "Sysmon source",
            }],
        },
    }

    payload = conn._build_llm_payload(row)

    assert payload["alert_time"] == "2026-12-06T21:10:56+0330"
    assert payload["event_time"] == "2026-12-06T20:03:45+0330"
    assert payload["time_window"] == {
        "earliest": "2026-12-06T19:50:00+0330",
        "latest": "2026-12-06T20:50:00+0330",
        "search_time": "2026-12-06T21:10:42+0330",
        "source": "notable_info",
    }
    assert payload["rule_name"] == "ESCU - Windows Suspicious C2 Named Pipe - Rule"
    assert payload["rule"]["title"] == "An instance of Discord.exe on win-dc-tcontreras-attack-range-356.attackrange.local."
    assert payload["rule"]["title_template"] == "An instance of $process_name$ on $dest$."
    assert payload["rule"]["description_template"] == "The following analytic detects suspicious C2 named pipes."
    assert payload["rule"]["spl"].startswith("`sysmon`")
    assert payload["rule"]["macro_definitions"][0]["name"] == "sysmon"
    assert payload["alert_fields"]["process_id"] == "7000"
    assert payload["alert_fields"]["signature_id"] == "17"
    assert payload["entity"] == "win-dc-tcontreras-attack-range-356.attackrange.local"
    assert payload["date_context"] == {
        "hour": 20,
        "wday": "Sunday",
        "is_business_hours": "no",
    }
    assert payload["rule"]["macro_definitions_caveat"]
    assert set(payload["time_window"]) <= {"earliest", "latest", "search_time", "source"}
    assert set(payload["_meta"]) == {"mode", "caveats"}


def test_existing_llm_payload_is_merged_with_rule_context_without_dropping_fields():
    conn = _conn(query_mode="simple")
    row = {
        "search_name": "ESCU - Windows Suspicious C2 Named Pipe - Rule",
        "llm_payload": {
            "rule_name": "ESCU - Windows Suspicious C2 Named Pipe - Rule",
            "rule": {
                "title": "Resolved title",
                "title_template": "An instance of $process_name$",
                "macro_definitions": [],
            },
            "alert_fields": {"process_id": "7000", "signature_id": "17"},
        },
        "_rule_context": {
            "spl": "`sysmon` | stats count",
            "title_template": "An instance of $process_name$ located in $process_path$",
            "description_template": "C2 named pipe description",
            "macros": [{"name": "sysmon", "definition": "index=*", "category": "data_source"}],
        },
    }

    conn._attach_flow_metadata(row)

    payload = row["llm_payload"]
    assert payload["rule"]["title_template"].startswith("An instance")
    assert payload["rule"]["spl"] == "`sysmon` | stats count"
    assert payload["rule"]["macro_definitions"][0]["name"] == "sysmon"
    assert payload["alert_fields"] == {"process_id": "7000", "signature_id": "17"}


def test_payload_builder_joins_rule_macro_catalog_context():
    conn = _conn(query_mode="simple")
    row = dict(_SIMPLE_ROW)
    row["_rule_context"] = {
        "search_name": _SIMPLE_ROW["search_name"],
        "spl": "`sysmon` | stats count by dest dvc process_guid process_name",
        "title_template": "process $process_name$ on $dest$",
        "description_template": "Known named-pipe activity",
        "earliest": "-60m",
        "latest": "now",
        "macros": [{
            "name": "sysmon",
            "category": "data_source",
            "is_active_filter": "no",
            "definition": "index=* source=XmlWinEventLog",
            "description": "Sysmon source",
        }],
    }

    payload = conn._build_llm_payload(row)

    assert payload["rule"]["spl"].startswith("`sysmon`")
    assert payload["rule"]["title_template"] == "process $process_name$ on $dest$"
    assert payload["rule"]["description_template"] == "Known named-pipe activity"
    assert payload["rule"]["macro_definitions"][0]["name"] == "sysmon"
    assert "rule_spl_unavailable" not in payload["_meta"]["caveats"]


@pytest.mark.asyncio
async def test_live_rule_snapshot_fetches_all_context_in_two_rest_calls(monkeypatch):
    from app.connectors import splunk as splunk_module

    class _Response:
        def __init__(self, payload: dict) -> None:
            self._payload = payload

        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return self._payload

    class _Client:
        def __init__(self) -> None:
            self.urls: list[str] = []

        async def __aenter__(self) -> "_Client":
            return self

        async def __aexit__(self, *_args: object) -> None:
            return None

        async def get(self, url: str, **_kwargs: object) -> _Response:
            self.urls.append(url)
            if url.endswith("/saved/searches"):
                return _Response({"entry": [
                    {
                        "name": "ESCU - Windows Suspicious C2 Named Pipe - Rule",
                        "content": {
                            "action.correlationsearch.enabled": "1",
                            "disabled": "0",
                            "cron_schedule": "*/5 * * * *",
                            "search": (
                                "`sysmon` `a` `b` `c` `d` `e` `f` `g` `h` `i` "
                                "| stats count by dest dvc process_guid process_name"
                            ),
                            "action.correlationsearch.annotations": (
                                '{"rule_id":"791b727c-deec-4fbe-a732-756131b3c5a1",'
                                '"security_domain":"endpoint"}'
                            ),
                            "action.notable.param.rule_title": "Pipe activity on $dest$",
                            "action.notable.param.rule_description": "Named pipe description",
                            "dispatch.earliest_time": "-60m",
                            "dispatch.latest_time": "now",
                            "description": "Full rule description",
                        },
                    },
                    {
                        "name": "ESCU - Disabled Rule",
                        "content": {
                            "action.correlationsearch.enabled": "1",
                            "disabled": "1",
                            "cron_schedule": "0 * * * *",
                            "search": "search index=main | stats count",
                            "action.correlationsearch.annotations": (
                                '{"rule_id":"disabled-rule"}'
                            ),
                            "action.notable.param.rule_title": "Disabled rule title",
                            "dispatch.earliest_time": "-1h",
                            "dispatch.latest_time": "now",
                        },
                    },
                ]})
            if url.endswith("/configs/conf-macros"):
                return _Response({"entry": [{
                    "name": "sysmon",
                    "content": {
                        "definition": "index=* source=XmlWinEventLog",
                        "description": "Sysmon source",
                    },
                }]})
            return _Response({"entry": []})

    client = _Client()
    monkeypatch.setattr(splunk_module.httpx, "AsyncClient", lambda **_kwargs: client)

    entries = await _conn(query_mode="simple").fetch_rule_context_entries()

    assert len(client.urls) == 2
    assert [url.rsplit("/", 2)[-2:] for url in client.urls] == [
        ["saved", "searches"],
        ["configs", "conf-macros"],
    ]
    by_name = {entry["rule_name"]: entry for entry in entries}
    context = by_name["ESCU - Windows Suspicious C2 Named Pipe - Rule"]
    assert context["spl"].startswith("`sysmon`")
    assert context["title_template"] == "Pipe activity on $dest$"
    assert context["description_template"] == "Named pipe description"
    assert context["earliest"] == "-60m"
    assert context["latest"] == "now"
    assert context["is_enabled"] is True
    assert context["cron_schedule"] == "*/5 * * * *"
    assert context["rule_id"] == "791b727c-deec-4fbe-a732-756131b3c5a1"
    assert context["security_domain"] == "endpoint"
    assert context["output_fields"] == ["dest", "dvc", "process_guid", "process_name"]
    assert [macro["name"] for macro in context["macros"]] == [
        "sysmon", "a", "b", "c", "d", "e", "f", "g", "h", "i"
    ]
    assert context["macros"][0]["category"] == "data_source"

    disabled = by_name["ESCU - Disabled Rule"]
    assert disabled["is_enabled"] is False
    assert disabled["cron_schedule"] == "0 * * * *"
    assert disabled["earliest"] == "-1h"
    assert disabled["latest"] == "now"


@pytest.mark.asyncio
async def test_rule_context_attaches_every_rule_from_one_durable_loader_call():
    conn = _conn(query_mode="simple")
    calls: list[list[str]] = []
    contexts: dict[str, dict[str, object]] = {}

    async def _load(names: list[str]) -> dict[str, dict[str, object]]:
        calls.append(list(names))
        return contexts

    conn.set_rule_context_loader(_load)
    rows = []
    for index in range(25):
        name = f"Rule {index:02d}"
        contexts[name.casefold()] = {
            "search_name": name,
            "spl": f"`macro_{index}` | stats count by dest",
            "title_template": f"Rule {index:02d} on $dest$",
            "macros": [{"name": f"macro_{index}", "definition": "index=notable"}],
        }
        rows.append({"_raw": f'search_name="{name}", dest="win-dc-1",'})

    await SplunkConnector._attach_rule_context(conn, None, rows)

    assert calls == [[f"Rule {index:02d}" for index in range(25)]]
    assert all("lookup_miss" not in row["_rule_context"] for row in rows)
    assert all("skipped" not in row["_rule_context"] for row in rows)
    assert rows[24]["_rule_context"]["spl"].startswith("`macro_24`")


def test_event_datetime_promotes_network_notable_without_first_time():
    """WAF/web notables often omit firstTime but carry attacker src IPs."""
    conn = _conn(query_mode="simple")
    epoch, source = conn._event_datetime(
        {"_time": "1764725375.0", "src": "78.38.153.140", "dest": "172.16.10.20"}
    )
    assert epoch is not None
    assert source == "first_event"


def test_payload_builder_surfaces_src_dest_at_top_level():
    conn = _conn(query_mode="simple")
    row = dict(_SIMPLE_ROW)
    row.pop("firstTime", None)
    row["src"] = "78.38.153.140"
    row["dest"] = "10.0.0.5"
    payload = conn._build_llm_payload(row)
    assert payload["src_ip"] == "78.38.153.140"
    assert payload["dest_ip"] == "10.0.0.5"
    assert payload["event_time_source"] == "first_event"


def test_payload_builder_recovers_rule_spl_and_macros_when_available():
    conn = _conn(query_mode="simple")
    row = dict(_SIMPLE_ROW)
    row["_rule_context"] = {
        "spl": "`sysmon` EventCode=10 TargetImage=*lsass.exe",
        "title_template": "process $SourceImage$ dumped LSASS on $dest$",
        "macros": [{"name": "sysmon", "definition": "index=* source=XmlWinEventLog"}],
        "earliest": "-4m",
        "latest": "now",
    }
    payload = conn._build_llm_payload(row)

    assert payload["rule"]["spl"].startswith("`sysmon`")
    assert payload["rule"]["macro_definitions"][0]["name"] == "sysmon"
    assert payload["rule"]["title_template"].startswith("process $SourceImage$")
    assert "rule_spl_unavailable" not in payload["_meta"]["caveats"]


def test_payload_builder_records_a_skipped_enrichment():
    conn = _conn(query_mode="simple")
    row = dict(_SIMPLE_ROW)
    row["_rule_context"] = {"skipped": "too_many_rules"}
    payload = conn._build_llm_payload(row)
    assert "rule_enrichment_skipped" in payload["_meta"]["caveats"]


def test_payload_alert_fields_exclude_metadata_columns():
    conn = _conn(query_mode="simple")
    row = dict(_SIMPLE_ROW)
    row["process_name"] = "lsass.exe"
    row["llm_payload"] = {"ignored": True}
    payload = conn._build_llm_payload(row)

    assert payload["alert_fields"]["process_name"] == "lsass.exe"
    assert "search_name" not in payload["alert_fields"]
    assert "llm_payload" not in payload["alert_fields"]
    assert not _ALERT_FIELD_EXCLUDE_RE.match("process_name")


def test_catalog_entries_use_vendor_rule_id_and_alert_fields():
    conn = _conn(query_mode="simple")
    row = dict(_SIMPLE_ROW)
    row["detection_id"] = "791b727c-deec-4fbe-a732-756131b3c5a1"
    row["llm_payload"] = {
        "rule_name": row["search_name"],
        "security_domain": "endpoint",
        "alert_fields": {"process_name": "lsass.exe", "dest": "win-dc-807"},
        "rule": {"spl": "`sysmon` EventCode=10"},
    }

    entries = conn.collect_rule_catalog_entries([{
        "raw_event": row,
        "llm_payload": row["llm_payload"],
    }])

    assert entries
    entry = entries[0]
    assert entry["rule_name"] == row["search_name"]
    assert entry["rule_id"] == "791b727c-deec-4fbe-a732-756131b3c5a1"
    assert entry["output_fields"] == ["dest", "process_name"]


def test_catalog_entries_do_not_use_search_name_as_rule_id():
    conn = _conn(query_mode="simple")
    entries = conn.collect_rule_catalog_entries([{
        "raw_event": dict(_SIMPLE_ROW),
        "llm_payload": {"rule_name": _SIMPLE_ROW["search_name"]},
    }])

    assert entries
    assert entries[0]["rule_id"] is None


def test_payload_unescapes_investigation_hint_from_raw():
    conn = _conn(query_mode="simple")
    raw = (
        'search_name="ESCU - Windows Suspicious C2 Named Pipe - Rule", '
        'dest="win-dc-1", '
        'contributing_events_search="| savedsearch \\"ESCU - Windows Suspicious C2 Named Pipe - Rule\\" | search dest=\\"win-dc-1\\""'
    )

    payload = conn._build_llm_payload({"_raw": raw})

    assert payload["investigation_hint"] == (
        '| savedsearch "ESCU - Windows Suspicious C2 Named Pipe - Rule" | search dest="win-dc-1"'
    )


def test_payload_does_not_synthesize_investigation_hint():
    conn = _conn(query_mode="simple")

    payload = conn._build_llm_payload({
        "_raw": 'search_name="ESCU - Test - Rule", dest="win-dc-1",',
    })

    assert payload["investigation_hint"] is None


def test_simple_notable_spl_only_projects_time_and_raw():
    compact = " ".join(_SIMPLE_NOTABLE_SPL.split())
    assert compact == "search index=notable | table _time _raw"


def test_payload_hydrates_dynamic_fields_from_raw_only():
    conn = _conn(query_mode="simple")
    raw = (
        'search_name="ESCU - Windows Suspicious C2 Named Pipe - Rule", '
        'dest="win-dc-1", dvc="win-dc-1", pipe_name="\\\\mojo.7001", '
        'process_name="Discord.exe", process_path="C:\\\\Discord.exe", '
        'process_guid="{GUID}", signature="PipeEvent (Pipe Created)", '
        'signature_id="17", count="1", firstTime="2026-12-06T20:03:45", '
        'risk_score="50.0", entity="win-dc-1", entity_type="system"'
    )
    payload = conn._build_llm_payload({"_time": "2026-12-06T21:10:56.000+0330", "_raw": raw})

    assert payload["rule_name"] == "ESCU - Windows Suspicious C2 Named Pipe - Rule"
    assert payload["finding_count"] == 1
    assert payload["risk_score"] == 50.0
    assert payload["entity"] == "win-dc-1"
    assert payload["alert_fields"]["pipe_name"] == "\\mojo.7001"
    assert payload["alert_fields"]["process_name"] == "Discord.exe"
    assert payload["alert_fields"]["process_path"] == "C:\\Discord.exe"
    assert payload["alert_fields"]["signature"] == "PipeEvent (Pipe Created)"


def test_payload_hydrates_stash_fields_as_alert_fields_without_duplication():
    conn = _conn(query_mode="simple")
    row = dict(_SIMPLE_ROW)
    row.pop("firstTime", None)
    row["search_name"] = [
        "ESCU - Access LSASS Memory for Dump Creation - Rule",
        "ESCU - Access LSASS Memory for Dump Creation - Rule",
    ]
    row["signature"] = ["PipeEvent (Pipe Created)", "PipeEvent (Pipe Created)"]

    payload = conn._build_llm_payload(row)

    assert payload["rule_name"] == "ESCU - Access LSASS Memory for Dump Creation - Rule"
    assert payload["alert_fields"]["process_name"] == "lsass.exe"
    assert payload["alert_fields"]["signature"] == "PipeEvent (Pipe Created)"
    assert "search_name" not in payload["alert_fields"]


def test_time_window_uses_notable_info_when_present():
    conn = _conn()
    window = conn._time_window(
        {"info_min_time": "1793090430.0", "info_max_time": "1793090430.9", "info_search_time": "1793091030.98"}
    )
    assert window["source"] == "notable_info"
    assert window["earliest"].startswith("2026-10-27T")


def test_time_window_preserves_configured_expression_as_display_only():
    conn = _conn()
    window = conn._time_window(
        {
            "info_min_time": "1793090430.0",
            "info_max_time": "1793094030.0",
            "rule_earliest": "-65m@m",
            "rule_latest": "-5m@m",
        }
    )

    assert window["earliest"] is not None
    assert window["latest"] is not None
    assert window["configured_earliest"] == "-65m@m"
    assert window["configured_latest"] == "-5m@m"
    assert window["quality"] == "valid"


def test_time_window_is_unknown_rather_than_invented():
    conn = _conn()
    window = conn._time_window({})
    assert window["earliest"] is None
    assert window["latest"] is None
    assert window["search_time"] is None
    assert window["source"] == "unknown"
    assert window["quality"] == "missing"
    assert window["duration_seconds"] == 0
    assert window["score_contribution"] == 0


def test_macro_refs_are_deduplicated_without_a_count_limit():
    conn = _conn()
    spl = "`sysmon` `sysmon` `a_filter` `b` `c` `d` `e` `f` `g` `h` `i` `j`"
    refs = conn._macro_refs(spl)
    assert refs[0] == "sysmon"
    assert len(refs) == len(set(refs))
    assert refs == ["sysmon", "a_filter", "b", "c", "d", "e", "f", "g", "h", "i", "j"]


def test_annotations_fall_back_to_the_json_blob():
    conn = _conn()
    row = {"annotations": '{"mitre_attack": ["T1059"], "kill_chain_phases": ["Execution"]}'}
    annotations = conn._annotations_from_row(row)
    assert annotations["mitre_attack"] == ["T1059"]
    assert annotations["kill_chain_phases"] == ["Execution"]
    assert annotations["cve"] is None


def test_annotations_fill_missing_blob_fields_when_mitre_is_flattened():
    conn = _conn()
    row = {
        "annotations_mitre_attack": ["T1055", "T1559"],
        "annotations": (
            '{"mitre_attack":["T1055","T1559"],'
            '"analytic_story":["Cobalt Strike"],'
            '"data_source":["Sysmon EventID 17"],'
            '"kill_chain_phases":["Execution"],'
            '"type":"TTP"}'
        ),
    }

    annotations = conn._annotations_from_row(row)

    assert annotations["mitre_attack"] == ["T1055", "T1559"]
    assert annotations["analytic_story"] == ["Cobalt Strike"]
    assert annotations["data_source"] == ["Sysmon EventID 17"]
    assert annotations["kill_chain_phases"] == ["Execution"]
    assert annotations["type"] == "TTP"


def test_annotations_normalize_semicolon_separated_multivalue_fields():
    conn = _conn()
    row = {
        "annotations_mitre_attack": "T1021.002;T1055;T1559",
        "annotations_analytic_story": "Cobalt Strike;Brute Ratel C4",
        "annotations_data_source": "Sysmon EventID 17;Sysmon EventID 18",
        "annotations_kill_chain_phases": "Exploitation;Installation",
        "annotations_type": "TTP",
    }

    annotations = conn._annotations_from_row(row)

    assert annotations["mitre_attack"] == ["T1021.002", "T1055", "T1559"]
    assert annotations["analytic_story"] == ["Cobalt Strike", "Brute Ratel C4"]
    assert annotations["data_source"] == ["Sysmon EventID 17", "Sysmon EventID 18"]
    assert annotations["kill_chain_phases"] == ["Exploitation", "Installation"]
    assert annotations["type"] == "TTP"


# ─── normalize wiring ────────────────────────────────────────────────────────


def test_normalize_attaches_the_built_payload_and_provenance():
    conn = _conn(query_mode="simple")
    conn._poll_provenance = {
        "source": "splunk",
        "query_mode": "simple",
        "reason": "volume_above_threshold",
        "notable_volume": 24_310,
        "threshold": 20_000,
        "llm_payload_source": "code",
        "caveats": ["simple_query_projection"],
    }
    event = conn.normalize(dict(_SIMPLE_ROW))

    raw = event["raw_event"]
    assert raw["llm_payload"]["_meta"]["mode"] == "simple"
    assert raw["runbook_provenance"]["query_mode"] == "simple"
    assert raw["runbook_provenance"]["notable_volume"] == 24_310


@pytest.mark.parametrize(
    ("raw", "expected_id"),
    [
        (
            {
                "_time": "1793091032",
                "_raw": 'notable_id="nid-1", source="Rule A"',
            },
            "nid-1",
        ),
        (
            {
                "_time": "1793091032",
                "_raw": 'orig_sid="sid-1", orig_rid="rid-1", source="Rule A"',
            },
            "sid-1@@rid-1",
        ),
        (
            {
                "_time": "1793091032",
                "_raw": 'source="Rule A", dest="host-1"',
            },
            "48ce663874f5e4613f870e7be8925ad9",
        ),
    ],
)
def test_normalize_uses_one_canonical_notable_id_without_hydration(raw, expected_id):
    conn = _conn(query_mode="simple")
    conn._poll_provenance = {
        "source": "splunk",
        "query_mode": "simple",
        "reason": "volume_above_threshold",
        "llm_payload_source": "code",
    }

    ordered = conn._order_and_checkpoint([dict(raw)])
    event = conn.normalize(ordered[0])

    normalized = event["raw_event"]
    assert event["external_id"] == expected_id
    assert event["event_id"] == expected_id
    assert normalized["notable_id"] == expected_id
    assert normalized["llm_payload"]["alert_id"] == expected_id
    checkpoint = conn.get_checkpoint()
    assert checkpoint is not None
    assert checkpoint["time"] == "1793091032"
    assert checkpoint["id"] == expected_id
    assert checkpoint["seen"] == [expected_id]
    assert checkpoint["scope"] == conn._checkpoint_scope


def test_normalize_keeps_the_query_payload_when_the_pipeline_provided_one():
    conn = _conn()
    conn._poll_provenance = {"source": "splunk", "query_mode": "pipeline", "llm_payload_source": "query"}
    row = dict(_SIMPLE_ROW)
    row["llm_payload"] = '{"rule": {"title": "from the query"}}'
    event = conn.normalize(row)

    # Verbatim: the query's own payload keeps its wire form; fusion parses it.
    assert event["raw_event"]["llm_payload"] == '{"rule": {"title": "from the query"}}'
    assert event["raw_event"]["runbook_provenance"]["query_mode"] == "pipeline"


def test_normalize_does_not_fabricate_a_payload_for_pipeline_rows():
    conn = _conn()
    conn._poll_provenance = {"source": "splunk", "query_mode": "pipeline", "llm_payload_source": "query"}
    event = conn.normalize(dict(_SIMPLE_ROW))
    assert "llm_payload" not in event["raw_event"]


def test_normalize_builds_payload_for_operator_spl_from_raw_stash():
    conn = _conn()
    conn._poll_provenance = {"source": "splunk", "query_mode": "custom", "llm_payload_source": None}
    event = conn.normalize(dict(_SIMPLE_ROW))
    assert event["raw_event"]["llm_payload"]["rule_name"] == _SIMPLE_ROW["search_name"]
    assert event["raw_event"]["llm_payload"]["alert_fields"]["process_name"] == "lsass.exe"
    assert event["raw_event"]["runbook_provenance"]["query_mode"] == "custom"


# --- Canonical endpoint with cached rule context ---------------------------


@pytest.mark.asyncio
async def test_build_splunk_llm_payload_endpoint_attaches_cached_rule_context(monkeypatch):
    import uuid
    from app.api.router import build_splunk_llm_payload
    from app.db import splunk_rule_context_repo as repo

    tenant_id = uuid.uuid4()
    connector_id = uuid.uuid4()
    calls = []

    class _Conn:
        async def __aenter__(self): return self
        async def __aexit__(self, *_a): return None

    class _Engine:
        def begin(self): return _Conn()

    async def _load(connection, **kwargs):
        calls.append(kwargs)
        return {
            "rule a": {
                "search_name": "Rule A",
                "spl": "`sysmon` | stats count",
                "title_template": "Rule $dest$",
                "description_template": "desc",
                "macros": [{"name": "sysmon", "definition": "index=*"}],
            }
        }

    monkeypatch.setattr(repo, "load_rule_contexts", _load)
    monkeypatch.setattr("app.db.engine.get_engine", lambda: _Engine())

    row = dict(_SIMPLE_ROW)
    row["search_name"] = "Rule A"
    result = await build_splunk_llm_payload({
        "row": row,
        "query_mode": "custom",
        "tenant_id": str(tenant_id),
        "connector_id": str(connector_id),
        "rule_name": "Rule A",
    })

    assert len(calls) == 1
    assert calls[0]["tenant_id"] == tenant_id
    assert calls[0]["connector_id"] == connector_id
    assert calls[0]["rule_names"] == ["rule a"]
    assert result["rule"]["spl"] == "`sysmon` | stats count"
    assert result["rule"]["title_template"] == "Rule $dest$"
    assert result["rule"]["macro_definitions"][0]["name"] == "sysmon"
