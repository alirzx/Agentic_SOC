from __future__ import annotations

import inspect
from pathlib import Path
from uuid import uuid4

import pytest
from app.services import engine as engine_module
from app.services.case_dedup_witnesses import (
    attach_case_witnesses,
    detach_case_witnesses,
)


def test_engine_never_clears_case_membership_or_deletes_a_case() -> None:
    source = Path(engine_module.__file__).read_text(encoding="utf-8")
    assert "case_id = NULL" not in source
    assert "DELETE FROM aisoc_cases" not in source

    cleanup_source = inspect.getsource(
        engine_module.CorrelationEngine._cleanup_invalid_correlation_cases
    )
    assert "needs_review" in cleanup_source
    assert "DELETE" not in cleanup_source
    assert "case_id = NULL" not in cleanup_source


def test_engine_keeps_losers_in_observation_ledger() -> None:
    reconcile_source = inspect.getsource(
        engine_module.CorrelationEngine._reconcile_hidden_losers
    )
    assert "UPDATE correlation_observations" not in reconcile_source
    assert "aisoc_cases" in reconcile_source


class _FakeConn:
    def __init__(self, fetchrow_result=None, execute_result="DELETE 1") -> None:
        self.fetchrow_result = fetchrow_result or {"inserted": 2}
        self.execute_result = execute_result
        self.calls: list[tuple[str, tuple]] = []

    async def fetchrow(self, query, *args):
        self.calls.append((query, args))
        return self.fetchrow_result

    async def execute(self, query, *args):
        self.calls.append((query, args))
        return self.execute_result


@pytest.mark.asyncio
async def test_attach_case_witnesses_inserts_only_under_canonical_winners() -> None:
    conn = _FakeConn()
    tenant = uuid4()
    case_id = uuid4()
    winner = uuid4()
    loser = uuid4()

    attached = await attach_case_witnesses(
        conn,
        tenant,
        case_id,
        [winner],
        witness_ids=[loser],
    )

    assert attached == 2
    query, args = conn.calls[0]
    assert "INSERT INTO case_dedup_witnesses" in query
    assert "a.canonical_alert_id = ANY($3::uuid[])" in query
    assert "ON CONFLICT (tenant_id, case_id, alert_id) DO NOTHING" in query
    assert "observation_key" in query
    assert args[0] == tenant
    assert args[1] == case_id
    assert args[2] == [winner]
    assert args[3] == [loser]


@pytest.mark.asyncio
async def test_attach_case_witnesses_without_winners_is_a_noop() -> None:
    conn = _FakeConn()
    assert await attach_case_witnesses(conn, uuid4(), uuid4(), []) == 0
    assert conn.calls == []


@pytest.mark.asyncio
async def test_detach_case_witnesses_scopes_delete_to_case() -> None:
    conn = _FakeConn(execute_result="DELETE 3")
    tenant = uuid4()
    case_id = uuid4()

    removed = await detach_case_witnesses(conn, tenant, case_id)

    assert removed == 3
    query, args = conn.calls[0]
    assert "DELETE FROM case_dedup_witnesses" in query
    assert "case_id = $2::uuid" in query
    assert args[0] == tenant
    assert args[1] == case_id
