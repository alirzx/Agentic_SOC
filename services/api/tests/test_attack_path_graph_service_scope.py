"""Tenant scope regression tests for Neo4j Attack Path graph writes."""

from __future__ import annotations

import asyncio

from app.services import graph_service


class _Session:
    def __init__(self):
        self.calls = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def run(self, query, **params):
        self.calls.append((query, params))
        return _Result()


class _Result:
    async def single(self):
        return None

    def __aiter__(self):
        return self

    async def __anext__(self):
        raise StopAsyncIteration


def test_upsert_case_node_includes_tenant_in_merge_and_alert_links(monkeypatch):
    session = _Session()

    class _Context:
        async def __aenter__(self):
            return session

        async def __aexit__(self, exc_type, exc, tb):
            return False

    monkeypatch.setattr(graph_service, "get_session", lambda: _Context())

    asyncio.run(
        graph_service.upsert_case_node(
            "82429321-4423-421a-ac38-a0ab00621cdc",
            "00000000-0000-0000-0000-000000000001",
            "Dynamic domain campaign",
            "medium",
            ["alert-owned"],
        )
    )

    combined = "\n".join(query for query, _params in session.calls)
    assert "MERGE (c:Case {id: $id, tenant_id: $tenant_id})" in combined
    assert "MERGE (a:Alert {id: $alert_id, tenant_id: $tenant_id})" in combined
    assert all(params.get("tenant_id") == "00000000-0000-0000-0000-000000000001" for _query, params in session.calls)
