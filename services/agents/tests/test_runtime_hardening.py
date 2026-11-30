from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.memory import institutional, outcomes
from app.core import cost_telemetry


@pytest.mark.asyncio
async def test_feedback_requires_durable_write(monkeypatch):
    monkeypatch.setattr(institutional, "_get_pool", AsyncMock(return_value=None))
    monkeypatch.setattr(institutional, "_FALLBACK", {})
    await outcomes.record_outcome("a", "sample", disposition="needs_review", confidence=.5)
    assert not await outcomes.record_analyst_feedback("a", "sample", feedback="good")
    assert await outcomes.lookup_prior("b", "sample") is None


@pytest.mark.asyncio
async def test_raw_memory_insert_generates_id(monkeypatch):
    pool = MagicMock()
    conn = AsyncMock()
    pool.acquire.return_value.__aenter__.return_value = conn
    monkeypatch.setattr(institutional, "_get_pool", AsyncMock(return_value=pool))
    assert await institutional.institutional_set("a", "sample", {})
    sql, tenant, key, *_ = conn.execute.await_args.args
    assert "gen_random_uuid()" in sql and "ON CONFLICT (tenant_id, key)" in sql
    assert (tenant, key) == ("a", "sample")


def test_manual_task_and_suppression_use_pg16_uuid():
    sql = (Path(institutional.__file__).parents[1] / "investigator" / "ledger.py").read_text()
    assert "uuid_generate_v4()" not in sql
