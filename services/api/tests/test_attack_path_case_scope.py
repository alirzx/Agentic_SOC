"""Tenant-scoped relational Attack Path fallback tests."""

from __future__ import annotations

from types import SimpleNamespace
from uuid import UUID

import pytest
from app.api.v1.endpoints.graph import _attack_path_from_relational


class _FakeResult:
    def __init__(self, row):
        self.row = row

    def fetchone(self):
        return self.row


class _FakeDb:
    def __init__(self, case_row=None):
        self.case_row = case_row
        self.calls = []

    async def execute(self, statement, params=None):
        sql = str(statement)
        self.calls.append((sql, params or getattr(statement, "params", {})))
        if "FROM aisoc_cases" in sql and "case_number" in sql:
            return _FakeResult(self.case_row)
        if "FROM aisoc_cases" in sql:
            return _FakeResult(self.case_row)
        return _FakeResult(None)


@pytest.mark.asyncio
async def test_relational_attack_path_resolves_uuid_with_tenant(monkeypatch):
    tenant_id = UUID("00000000-0000-0000-0000-000000000001")
    case_id = UUID("82429321-4423-421a-ac38-a0ab00621cdc")

    db = _FakeDb(
        SimpleNamespace(
            id=case_id,
            title="Dynamic domain campaign",
            severity="medium",
            mitre_techniques=["T1189"],
        )
    )

    async def _rollup(*args, **kwargs):
        return [
            {
                "entity_type": "domain",
                "normalized_value": "tracker.dler.org",
                "display_value": "tracker.dler.org",
                "alert_count": 15,
                "observation_count": 3,
                "source": "correlation_observations",
                "alert_ids": ["alert-owned"],
            }
        ]

    monkeypatch.setattr(
        "app.api.v1.endpoints.graph.load_case_entity_rollup",
        _rollup,
    )

    result = await _attack_path_from_relational(db, tenant_id=tenant_id, case_id=str(case_id))

    assert result is not None
    assert any(node["id"] == "domain:tracker.dler.org" for node in result["nodes"])
    assert any(edge["type"] == "INCLUDES_ENTITY" for edge in result["edges"])
    assert any("tenant_id = :tenant_id" in sql for sql, _params in db.calls)


@pytest.mark.asyncio
async def test_relational_attack_path_returns_none_for_unknown_case(monkeypatch):
    tenant_id = UUID("00000000-0000-0000-0000-000000000001")
    db = _FakeDb(None)

    monkeypatch.setattr(
        "app.api.v1.endpoints.graph.load_case_entity_rollup",
        lambda *args, **kwargs: [],
    )

    result = await _attack_path_from_relational(
        db,
        tenant_id=tenant_id,
        case_id="82429321-4423-421a-ac38-a0ab00621cdc",
    )

    assert result is None
