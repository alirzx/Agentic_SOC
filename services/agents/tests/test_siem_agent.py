"""SiemInvestigateAgent: LLM proposes SPL → tool executes → ledger tool_call."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from app.integrations.splunk.models import SplunkSearchResult
from app.investigator.siem_agent import run_siem_investigate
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
