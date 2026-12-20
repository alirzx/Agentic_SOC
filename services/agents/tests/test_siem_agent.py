"""SiemInvestigateAgent: LLM proposes SPL → tool executes → ledger tool_call."""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from app.core.cost_telemetry import CallRecord
from app.integrations.splunk.models import SplunkSearchResult
from app.investigator.siem_agent import (
    _extract_entities,
    _fallback_searches,
    _propose_searches,
    run_siem_investigate,
)
from app.investigator.state import InvestigatorState, StepKind


@pytest.mark.asyncio
async def test_siem_agent_logs_tool_calls_for_each_spl() -> None:
    state = InvestigatorState(
        case_id="case-1",
        tenant_id="00000000-0000-0000-0000-000000000001",
        alert_summary="Suspicious login on dc01",
        raw_alert={"hostname": "dc01", "username": "admin", "src_ip": "10.1.2.3"},
    )
    proposal = {
        "searches": [
            {
                "query": 'index=wineventlog host="dc01" EventCode=4624',
                "earliest": "-6h",
                "reason": "Auth events on victim host",
            },
            {
                "query": 'index=firewall src_ip="10.1.2.3"',
                "earliest": "-24h",
                "reason": "Network from attacker IP",
            },
        ],
        "summary": "Auth + firewall pivots",
    }
    search_result = SplunkSearchResult(
        status="SUCCESS_WITH_RESULTS",
        search_id="sid-1",
        event_count=2,
        events=[],
        query_hash="abc",
    )

    with (
        patch(
            "app.integrations.splunk.inventory.load_inventory",
            new=AsyncMock(
                return_value={
                    "indexes": [{"name": "wineventlog", "sourcetypes": ["WinEventLog:Security"], "count": 1}],
                    "datamodels": [],
                    "assets": [],
                    "fields_by_index": {},
                }
            ),
        ),
        patch("app.investigator.siem_agent._propose_searches", new=AsyncMock(return_value=proposal)),
        patch("app.investigator.siem_agent._execute_via_connector", new=AsyncMock(return_value=None)),
        patch(
            "app.integrations.splunk.tool.run_splunk_search",
            new=AsyncMock(return_value=search_result),
        ) as mock_search,
        patch("app.investigator.siem_agent.validate_spl_query"),
    ):
        out = await run_siem_investigate(state.to_dict())

    final = InvestigatorState.from_dict(out)
    tool_calls = [e for e in final.audit_log if e.kind == StepKind.TOOL_CALL]
    assert len(tool_calls) == 2
    assert all(e.metadata.get("tool") == "splunk_search" for e in tool_calls)
    assert tool_calls[0].metadata["args"]["query"]
    assert tool_calls[0].metadata["result"]["status"] == "SUCCESS_WITH_RESULTS"
    assert mock_search.await_count == 2
    assert final.context_bundle.get("siem_investigate", {}).get("search_count") == 2


@pytest.mark.asyncio
async def test_siem_agent_fallback_when_llm_empty() -> None:
    state = InvestigatorState(
        case_id="case-2",
        tenant_id="00000000-0000-0000-0000-000000000001",
        alert_summary="host pivot",
        raw_alert={"hostname": "wkst-9"},
    )
    search_result = SplunkSearchResult(
        status="SUCCESS_NO_RESULTS",
        search_id="sid-2",
        event_count=0,
        events=[],
        query_hash="def",
    )
    with (
        patch(
            "app.integrations.splunk.inventory.load_inventory",
            new=AsyncMock(
                return_value={
                    "indexes": [{"name": "main", "sourcetypes": [], "count": 0}],
                    "datamodels": [],
                    "assets": [],
                    "fields_by_index": {},
                }
            ),
        ),
        patch("app.investigator.siem_agent._propose_searches", new=AsyncMock(return_value={"searches": []})),
        patch("app.investigator.siem_agent._execute_via_connector", new=AsyncMock(return_value=None)),
        patch(
            "app.integrations.splunk.tool.run_splunk_search",
            new=AsyncMock(return_value=search_result),
        ) as mock_search,
        patch("app.investigator.siem_agent.validate_spl_query"),
    ):
        out = await run_siem_investigate(state.to_dict())

    final = InvestigatorState.from_dict(out)
    tool_calls = [e for e in final.audit_log if e.kind == StepKind.TOOL_CALL]
    assert len(tool_calls) >= 1
    assert "wkst-9" in tool_calls[0].metadata["args"]["query"]
    assert mock_search.await_count >= 1


def test_orchestrator_graph_includes_siem_investigate() -> None:
    from app.investigator import orchestrator as orch

    orch._GRAPH = None
    graph = orch._build_graph()
    # LangGraph compiled graphs expose node names via get_graph().nodes
    nodes = set(graph.get_graph().nodes)
    assert "siem_investigate" in nodes
    assert "recon" in nodes
    assert "forensic" in nodes


def test_extract_entities_from_alert_fields_and_summary() -> None:
    state = InvestigatorState(
        case_id="case-ent",
        tenant_id="00000000-0000-0000-0000-000000000001",
        alert_summary="Primary entity: host:cao01vw148\nRoles: execution:powershell",
        raw_alert={
            "llm_payload": {
                "alert_fields": {
                    "dest": "cao01vw148.cao.ir",
                    "user": "a-tavana",
                }
            },
            "tags": {
                "entity_matches": [
                    {"kind": "host", "value": "cao01vw148"},
                    {"kind": "user", "value": "a-tavana"},
                ]
            },
        },
    )
    entities = _extract_entities(state)
    assert "cao01vw148.cao.ir" in entities["host"]
    assert "cao01vw148" in entities["host"]
    assert "a-tavana" in entities["user"]
    fallback = _fallback_searches(state, {"indexes": [{"name": "sysmon"}]})
    assert fallback
    assert "cao01vw148" in fallback[0]["query"] or "cao01vw148.cao.ir" in fallback[0]["query"]


def test_extract_entities_flattens_multivalue_dest_ip_lists() -> None:
    """Regression: list-valued dest_ip used to AttributeError the SIEM stage."""
    state = InvestigatorState(
        case_id="case-mv",
        tenant_id="00000000-0000-0000-0000-000000000001",
        alert_summary="Graph-correlated campaign on ip:172.16.239.65",
        raw_alert={
            "alert_fields": {
                "src": "185.93.89.167",
                "dest_ip": [
                    "192.168.30.183",
                    "172.16.239.65",
                    "192.168.30.169",
                    "172.18.0.1",
                ],
            },
            # Mimic the bad hydration that appended the array as one element.
            "affected_ips": [
                ["192.168.30.183", "172.16.239.65", "192.168.30.169"],
                "185.93.89.167",
            ],
        },
    )
    entities = _extract_entities(state)
    assert "172.16.239.65" in entities["ip"]
    assert "185.93.89.167" in entities["ip"]
    assert "192.168.30.183" in entities["ip"]
    # No nested list leaked into the bucket as a stringified blob.
    assert all(isinstance(v, str) and not v.startswith("[") for v in entities["ip"])
    fallback = _fallback_searches(state, {"indexes": [{"name": "web"}]})
    assert fallback
    # Fallback pivots on the first harvested IP — any flattened value is fine.
    assert any(ip in fallback[0]["query"] for ip in entities["ip"][:3])


@pytest.mark.asyncio
async def test_propose_searches_reads_call_record_attributes() -> None:
    """Regression: CallRecord is not a dict — ``.get`` used to AttributeError."""
    state = InvestigatorState(
        case_id="case-3",
        tenant_id="00000000-0000-0000-0000-000000000001",
        alert_summary="web path traversal",
        raw_alert={"src_ip": "172.16.239.65"},
    )
    payload = {
        "searches": [
            {
                "query": 'index=web src_ip="172.16.239.65"',
                "earliest": "-6h",
                "reason": "Pivot on attacker IP",
            }
        ],
        "summary": "Web attack pivot",
    }
    response = SimpleNamespace(content=json.dumps(payload))
    record = CallRecord(
        model="GPT-6-Luna",
        prompt_tokens=10,
        completion_tokens=20,
        latency_ms=12.0,
        cost_usd=0.0,
    )
    with (
        patch("app.investigator.siem_agent.resolve_model_alias", return_value="GPT-6-Luna"),
        patch("app.investigator.siem_agent.make_chat_model", return_value=object()),
        patch("app.investigator.siem_agent.safe_ainvoke", new=AsyncMock(return_value=response)),
        patch("app.investigator.siem_agent.last_llm_call_record", return_value=record),
    ):
        out = await _propose_searches(state, catalogue="indexes: web")

    assert out["searches"][0]["query"].startswith("index=web")
    assert not any(e.kind == StepKind.ERROR for e in state.audit_log)
