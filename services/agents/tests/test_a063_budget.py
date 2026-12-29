"""Synthetic protected input, deterministic usage metadata, no provider."""
import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from langchain_core.messages import HumanMessage

from app.core import cost_telemetry as costs
from app.core.workflow_budget import WorkflowBudget
from app.llm import contract
from app.runtime.engine import operational


def answer(inputs, outputs):
    return SimpleNamespace(content="fixture", usage_metadata={
        "input_tokens": inputs, "output_tokens": outputs, "total_tokens": inputs+outputs,
        "input_token_details": {"cache_read": 250}, "output_token_details": {"reasoning": 100},
    })


@pytest.mark.asyncio
@pytest.mark.parametrize("limit", [32000, 40000, 48000, 64000])
async def test_seven_turn_admission(limit):
    book = WorkflowBudget(limit, 10, 10000)
    tracker = costs.CostTracker("fixture", "workspace", budget=book)
    model = SimpleNamespace(max_retries=0, max_tokens=2048, ainvoke=AsyncMock(return_value=answer(2250, 650)))
    for profile in ("planner", "assessment", "siem", "forensic", "advisory", "report", "persian"):
        # 8 KB projected input per turn. Cached and reasoning counts are subsets.
        await book.invoke(model, [HumanMessage(content="evidence " * 890)], {}, profile, tracker)
    assert book.admitted == 7 and book.used == 20300
    assert all(row["reserved"] > row["actual"] == 2900 for row in tracker.attempts)


@pytest.mark.asyncio
async def test_overrun_unknown_and_parallel_reservations():
    book = WorkflowBudget(2000, 5, 600)
    tracker = SimpleNamespace(attempts=[])
    event = asyncio.Event()
    entered = asyncio.Event()

    async def delayed(*_):
        entered.set()
        await event.wait()
        return answer(2100, 150)

    model = SimpleNamespace(max_retries=0, max_tokens=800, ainvoke=delayed)
    first = asyncio.create_task(book.invoke(model, [], {}, "planner", tracker))
    await asyncio.wait_for(entered.wait(), 2)
    with pytest.raises(RuntimeError, match="exhausted"):
        await book.invoke(model, [], {}, "siem", tracker)
    event.set()
    await first
    assert book.used == 2250 and tracker.attempts[0]["status"] == "reported_over_reservation"
    with pytest.raises(RuntimeError, match="exhausted"):
        await book.invoke(model, [], {}, "report", tracker)
    for usage in ({}, {"prompt_tokens": 200, "completion_tokens": 100, "total_tokens": 1}):
        book = WorkflowBudget(2000, 5, 600)
        model.ainvoke = AsyncMock(return_value={"usage": usage})
        await book.invoke(model, [], {}, "planner", tracker)
        assert tracker.attempts[-1]["actual"] is None
        assert book.used == tracker.attempts[-1]["reserved"]


@pytest.mark.asyncio
async def test_shared_attempt_and_parent_denial(monkeypatch, privacy_disabled):
    book = WorkflowBudget(2000, 3, 500)
    model = SimpleNamespace(model_name="fixture", max_retries=0, max_tokens=500,
                            _soc_profile="planner", ainvoke=AsyncMock(return_value=answer(500, 100)))
    monkeypatch.setattr(costs, "_get_pool", AsyncMock(return_value=None))
    child_calls = []

    def admit(*_):
        child_calls.append(1)

    attempt = uuid4()
    async with costs.CostTracker("fixture", "workspace", budget=book) as tracker:
        token = operational.provider_attempt.set(attempt)
        try:
            await contract.safe_ainvoke(model, [HumanMessage(content="first")], admit_provider_call=admit)
        finally:
            operational.provider_attempt.reset(token)
        with pytest.raises(RuntimeError, match="exhausted"):
            await contract.safe_ainvoke(model, [HumanMessage(content="second")], admit_provider_call=admit)
        assert child_calls == [1]
        assert tracker.attempts[0]["attempt"] == str(attempt)
        assert tracker._records[0].call_id == attempt
        costs.record_llm_call(answer(500, 100), call_id=attempt, model="fixture", latency_ms=1)
        assert tracker.total_tokens == book.used == 600
