import sqlite3
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from app.api import investigate
from app.core.workflow_budget import WorkflowBudget
from app.investigator import siem_agent
from scripts import a06_benchmark as bench


def test_benchmark_preflight():
    with pytest.raises(ValueError):
        bench.check({})
    for name in bench.GROUPS:
        assert bench.prompt(name).strip()


def test_shared_allowance(tmp_path):
    a, b = [sqlite3.connect(tmp_path / "ledger") for _ in range(2)]
    row = bench.reserve(a, "smoke", 2000, 4000)
    with pytest.raises(RuntimeError, match="unresolved"):
        bench.reserve(b, "triage", 1, 4000)
    with a:
        a.execute("UPDATE calls SET actual=1000 WHERE rowid=?", (row,))
    with pytest.raises(RuntimeError, match="budget"):
        bench.reserve(b, "smoke", 2001, 4000)
    with pytest.raises(RuntimeError, match="budget"):
        bench.reserve(b, "triage", 3001, 4000)
    bench.reserve(b, "smoke", 2000, 4000)


@pytest.mark.asyncio
async def test_finalization_and_unknown():
    book = WorkflowBudget(2000, 3, 500)
    tracker = SimpleNamespace(attempts=[])
    llm = SimpleNamespace(
        max_tokens=100, max_retries=0, ainvoke=AsyncMock(return_value={"usage": {"prompt_tokens": 40, "completion_tokens": 10}})
    )
    await book.invoke(llm, [], {}, "planner", tracker)
    assert book.used == 50
    with pytest.raises(RuntimeError):
        await book.invoke(llm, [], {}, "planner", tracker)
    await book.invoke(llm, [], {}, "report", tracker)
    llm.ainvoke.side_effect = TimeoutError()
    with pytest.raises(TimeoutError):
        await book.invoke(llm, [], {}, "persian", tracker)
    assert book.uncertain and len(tracker.attempts) == 3
    with pytest.raises(RuntimeError, match="denied"):
        await book.invoke(llm, [], {}, "persian", tracker)


@pytest.mark.asyncio
async def test_partial_report(monkeypatch):
    run = dict(status="failed", report_md="synthetic", report_md_fa="متن", _tenant_owner="owner")
    authorize = AsyncMock()
    monkeypatch.setattr(investigate, "_load_run_or_404", AsyncMock(return_value=run))
    monkeypatch.setattr(investigate, "require_run_owner", authorize)
    text = await investigate.get_report_md("id", None, "both")
    authorize.assert_awaited_once_with(None, "owner")
    assert "Partial report" in text and "ناقص" in text
    authorize.side_effect = PermissionError()
    with pytest.raises(PermissionError):
        await investigate.get_report_md("id", None)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("exc", "status"),
    [
        (PermissionError, "CREDENTIAL_UNAVAILABLE"),
        (TimeoutError, "SEARCH_TIMEOUT"),
        (ValueError, "INVALID_RESPONSE"),
        (OSError, "TRANSPORT_FAILURE"),
    ],
)
async def test_failure_is_not_empty_evidence(monkeypatch, exc, status):
    monkeypatch.setattr(siem_agent, "validate_spl_query", Mock())
    monkeypatch.setattr(siem_agent, "_execute_via_connector", AsyncMock(side_effect=exc("private")))
    result = await siem_agent._execute_search(Mock(), query="index=fixture", earliest="-1h", reason="test")
    assert result["status"] == status and "private" not in str(result)


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["smoke", "investigation"])
async def test_offline_http_benchmark(name, monkeypatch, privacy_enabled, capsys):
    import httpx
    from app.privacy.gateway import PrivacyGateway

    # Simulate the remote flag on an isolated local encoder for this offline test only.
    monkeypatch.setattr(PrivacyGateway, "is_remote", True)
    monkeypatch.setenv("FREEMODEL_IN_API_KEY", "synthetic-only")
    monkeypatch.setenv("AISOC_AGENTS_LLM_CONTRACT_ENFORCED", "1")
    monkeypatch.delenv("AISOC_RUNTIME_OPERATIONAL", raising=False)
    monkeypatch.setenv("AISOC_PRIVACY_BACKEND", "local")
    outputs = iter(
        ['{"ok":true}']
        if name == "smoke"
        else [
            '{"summary":"synthetic","confidence":0.55}',
            '{"summary":"plan","searches":[{"query":"index=fixture host=synthetic"}]}',
            '{"summary":"synthetic","confidence":0.55}',
            '{"summary":"synthetic","confidence":0.55}',
            "# Synthetic report",
            "# گزارش رخداد آزمایشی",
        ]
    )

    async def simulate(self, request):
        assert request.url.host == "freemodel.in"
        return httpx.Response(
            200,
            json=dict(
                model=bench.MODEL,
                id="fixture",
                object="chat.completion",
                created=1,
                choices=[dict(index=0, message=dict(role="assistant", content=next(outputs)), finish_reason="stop")],
                usage=dict(prompt_tokens=20, completion_tokens=5, total_tokens=25),
            ),
        )

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", simulate)
    db = sqlite3.connect(":memory:")
    import asyncio

    await asyncio.wait_for(bench.run(name, "native", 150000, db), 12)
    assert db.execute("SELECT sum(actual) FROM calls").fetchone()[0] == (25 if name == "smoke" else 150)
    assert "synthetic-only" not in capsys.readouterr().out
