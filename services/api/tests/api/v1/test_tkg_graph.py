from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import httpx
import pytest
from app.api.v1.deps import get_current_active_user, get_current_user
from app.api.v1.endpoints.tkg_graph import graph_access, router
from app.db.rls import get_tenant_db
from app.services.tkg.binding import Binding
from app.services.tkg.graph_gateway import GraphError, GraphGateway, Operation, select_graph_binding
from fastapi import FastAPI, HTTPException


def make_binding(*, workspace=None, kb=None):
    return Binding(uuid4(), workspace or uuid4(), "lab", kb or uuid4(), uuid4(), "synthetic", "splunk", "lab", None)


def binding_rows(*entries):
    return Mock(mappings=Mock(return_value=[{**vars(binding), "enabled": enabled} for binding, enabled in entries]))


def reader_secret(monkeypatch, path: Path, binding: Binding):
    monkeypatch.setenv("AISOC_TKG_ORIGIN_LAB", "https://tkg.example.test")
    monkeypatch.setenv("AISOC_TKG_SECRET_DIR", str(path))
    secret = path / "reader" / str(binding.tenant_id) / str(binding.id)
    secret.parent.mkdir(parents=True)
    secret.write_text("synthetic-fixture-token")
    return secret


def test_binding_selection_is_deterministic_and_fails_closed():
    first = make_binding()
    same = make_binding(workspace=first.tenant_id, kb=first.kb_id)
    elsewhere = make_binding(workspace=first.tenant_id)
    assert select_graph_binding([(same, True), (first, True)], None).id == min(first.id, same.id)
    with pytest.raises(GraphError, match="binding_ambiguous"):
        select_graph_binding([(first, True), (elsewhere, True)], None)
    with pytest.raises(GraphError, match="binding_not_configured"):
        select_graph_binding([], None)
    with pytest.raises(GraphError, match="binding_selection_invalid"):
        select_graph_binding([(first, True)], elsewhere.id)
    with pytest.raises(GraphError, match="binding_disabled"):
        select_graph_binding([(first, True), (elsewhere, False)], elsewhere.id)
    assert select_graph_binding([(first, True), (elsewhere, True)], elsewhere.id) == elsewhere


@pytest.mark.asyncio
async def test_gateway_rechecks_workspace_before_loading_binding(monkeypatch):
    binding = make_binding()
    db = AsyncMock()
    db.execute.return_value = binding_rows((binding, True))
    user = SimpleNamespace(tenant_id=binding.tenant_id, explicit_workspace=True, scopes=None, require_permission_db=AsyncMock())
    monkeypatch.setenv("AISOC_TKG_GRAPH_ENABLED", "true")
    with pytest.raises(HTTPException) as error:
        await graph_access(user, db, uuid4())
    assert error.value.status_code == 403
    db.execute.assert_not_called()
    selected = await graph_access(user, db, binding.tenant_id)
    assert selected.binding == binding
    user.require_permission_db.assert_awaited_once_with("alerts:read", db)
    assert db.execute.await_args.args[1] == {"tenant": binding.tenant_id, "selected": None}
    assert "WHERE tenant_id=:tenant" in str(db.execute.await_args.args[0])
    stale = await graph_access(user, db, binding.tenant_id, 'stale-generation')
    assert stale.error and stale.error.status == 409 and stale.error.code == 'binding_changed'


@pytest.mark.asyncio
async def test_gate_reads_reloads_credentials_and_discards_upstream_session_cookies(monkeypatch, tmp_path):
    binding = make_binding()
    secret = reader_secret(monkeypatch, tmp_path, binding)
    seen = []

    def upstream(request):
        seen.append((request.method, request.url.path, request.headers["authorization"], request.headers.get("cookie")))
        return httpx.Response(
            200, json={"id": str(binding.kb_id), "name": "Synthetic CAO"}, headers={"Set-Cookie": "synthetic=ignored; Secure; Path=/"}
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as client:
        gateway = GraphGateway(client)
        await gateway.read(binding, Operation.KB)
        secret.write_text("rotated-fixture-token")
        await gateway.read(binding, Operation.KB)
    path = f"/api/v1/kbs/{binding.kb_id}"
    assert seen == [
        ("GET", path, "Bearer synthetic-fixture-token", None),
        ("GET", path, "Bearer rotated-fixture-token", None),
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "code", "attempts"),
    [
        (302, "upstream_unavailable", 1),
        (401, "reader_rejected", 1),
        (404, "graph_resource_missing", 1),
        (429, "upstream_rate_limited", 1),
        (503, "upstream_unavailable", 2),
        (504, "upstream_timeout", 2),
    ],
)
async def test_gateway_translates_errors_and_never_follows_redirects(monkeypatch, tmp_path, status, code, attempts):
    binding = make_binding()
    reader_secret(monkeypatch, tmp_path, binding)
    calls = []

    def upstream(request):
        calls.append(request.url.host)
        return httpx.Response(status, content=b"internal error text", headers={"Location": "https://other.example.test"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream), follow_redirects=True) as client:
        with pytest.raises(GraphError, match=code):
            await GraphGateway(client).read(binding, Operation.KB)
    assert calls == ["tkg.example.test"] * attempts


@pytest.mark.asyncio
async def test_graph_routes_validate_input_metadata_and_failure_responses(monkeypatch, tmp_path):
    binding = make_binding()
    reader_secret(monkeypatch, tmp_path, binding)
    monkeypatch.setenv("AISOC_TKG_GRAPH_ENABLED", "true")
    monkeypatch.setenv("AISOC_TKG_GRAPH_PROOFS_ENABLED", "false")
    user = SimpleNamespace(tenant_id=binding.tenant_id, explicit_workspace=True, scopes=None, require_permission_db=AsyncMock())
    db = AsyncMock()
    db.execute.return_value = binding_rows((binding, True))
    requested = []

    def upstream(req):
        requested.append(req)
        if req.url.path.endswith("/graph/overview"):
            return httpx.Response(200, json={"nodes": [], "edges": [], "total_nodes": 0, "total_edges": 0})
        return httpx.Response(200, json={"id": str(uuid4()), "name": "Foreign fixture"})

    async def current_user():
        return user

    async def tenant_database():
        return db

    app = FastAPI()
    app.include_router(router, prefix="/api/v1")
    app.dependency_overrides[get_current_user] = current_user
    app.dependency_overrides[get_current_active_user] = current_user
    app.dependency_overrides[get_tenant_db] = tenant_database
    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as tkg:
        app.state.tkg_graph_gateway = GraphGateway(tkg)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://soc.test") as http:
            prefix = "/api/v1/tkg"
            invalid = await http.get(f"{prefix}/graph/overview", params={"kb_id": str(uuid4())})
            assert invalid.status_code == 422
            mismatch = await http.get(f"{prefix}/binding", headers={"X-Tenant-Id": str(uuid4())})
            assert mismatch.status_code == 403
            protected = await http.get(f"{prefix}/facts/{uuid4()}/evidence")
            assert protected.status_code == 403
            assert not requested
            response = await http.get(f"{prefix}/graph/overview", params={"at": "2026-11-30", "as_of": "2026-12-01"})
            assert response.status_code == 200 and response.headers["cache-control"] == "private, no-store"
            assert requested[0].url.params["at"] == "2026-11-30"
            assert requested[0].url.params["as_of"] == "2026-12-01"
            response = await http.get(f"{prefix}/binding")
            assert response.json()["state"] == "upstream_scope_mismatch"
            assert response.json()["knowledge_base"] is None
            assert "Foreign fixture" not in response.text


@pytest.mark.asyncio
async def test_public_graph_projection_keeps_documented_metadata_only(monkeypatch, tmp_path):
    binding = make_binding()
    reader_secret(monkeypatch, tmp_path, binding)
    entity, fact, derived = (str(uuid4()) for _ in range(3))
    node = {'id': entity, 'name': 'Host fixture', 'degree': 1, 'type_key': 'host', 'type_label': 'Host', 'color': '#a0b0c0', 'shape': 'circle'}
    citation = {'quote': None, 'filename': 'synthetic.txt', 'doc_version': 1, 'stale': False, 'document_deleted': False,
                'chunk_id': str(uuid4()), 'document_id': str(uuid4()), 'anchor': {'page': 1}, 'internal': 'discard-me'}
    step = {'seq': 0, 'fact_id': fact, 'subject': 'Host fixture', 'predicate': None, 'object': None,
            'evidence': [citation], 'premises': [], 'internal': 'discard-me'}
    conclusion = {'id': derived, 'predicate': 'related', 'object': 'Host fixture', 'rule_name': 'Fixture rule'}
    edge = {'id': fact, 'source': entity, 'target': entity, 'predicate': 'related', 'label': 'Related',
            'derived': False, 'premises': [], 'said_as': None, 'internal': 'discard-me'}
    graph = {'nodes': [node | {'internal': 'discard-me'}], 'edges': [edge]}
    responses = {
        Operation.KB: {'id': str(binding.kb_id), 'name': 'Synthetic KB', 'my_role': 'viewer'},
        Operation.ONTOLOGY: {'entity_types': [{'id': entity, 'key': 'host', 'label': 'Host', 'internal': 'discard-me'}],
                             'relation_types': []},
        Operation.OVERVIEW: graph | {'total_nodes': 1, 'total_edges': 1},
        Operation.NEIGHBORHOOD: graph,
        Operation.SEARCH: {'entities': [node], 'total': 1},
        Operation.ENTITY: {'entity': node, 'facts': [], 'names': [], 'derived': [conclusion], 'blocked': [], 'same_name': []},
        Operation.HISTORY: {'events': [], 'total': 0},
        Operation.EVIDENCE: {'evidence': [citation]},
        Operation.DERIVED: {'proof': {'derived': conclusion, 'steps': [step | {'premises': [step]}]}},
        Operation.VIOLATION: {'steps': None},
    }
    paths = {operation.value[0].format(resource=derived if operation is Operation.DERIVED else entity): data
             for operation, data in responses.items()}

    def upstream(req):
        data = paths[req.url.path.split(str(binding.kb_id), 1)[1]]
        return httpx.Response(200, json=data | {'internal': 'discard-me'})

    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as client:
        gateway = GraphGateway(client)
        from uuid import UUID
        for operation in responses:
            result = await gateway.read(binding, operation, resource=UUID(derived if operation is Operation.DERIVED else entity))
            assert 'discard-me' not in repr(result)
            if operation is Operation.DERIVED:
                assert result['proof']['steps'][0]['premises'][0]['evidence'][0]['anchor'] == {'page': 1}
            if operation is Operation.OVERVIEW:
                assert result['edges'][0]['said_as'] is None
            if operation is Operation.VIOLATION:
                assert result['steps'] is None

        paths[f'/facts/{entity}/evidence'] = {'evidence': [citation | {'doc_version': 'one'}]}
        with pytest.raises(GraphError, match='upstream_contract_invalid'):
            await gateway.read(binding, Operation.EVIDENCE, resource=UUID(entity))
        paths[f'/facts/{entity}/evidence'] = {'evidence': [{'filename': 'missing fields'}]}
        with pytest.raises(GraphError, match='upstream_contract_invalid'):
            await gateway.read(binding, Operation.EVIDENCE, resource=UUID(entity))


@pytest.mark.asyncio
async def test_graph_rejects_oversized_and_untyped_upstream_responses(monkeypatch, tmp_path):
    binding = make_binding()
    reader_secret(monkeypatch, tmp_path, binding)
    monkeypatch.setattr('app.services.tkg.graph_gateway.MAX_RESPONSE_BYTES', 32)
    for response, code in [(httpx.Response(200, json={'name': 'x' * 40}), 'upstream_response_limit'),
                           (httpx.Response(200, content=b'{}'), 'upstream_contract_invalid')]:
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda _: response)) as client:
            with pytest.raises(GraphError, match=code):
                await GraphGateway(client).read(binding, Operation.KB)


@pytest.mark.asyncio
@pytest.mark.parametrize("state", ["pending", "provisioning", "retry_scheduled", "failed", "conflict", "disabled", "ready"])
async def test_workspace_owner_without_sources(monkeypatch, state):
    monkeypatch.setenv("AISOC_TKG_GRAPH_ENABLED", "true")
    monkeypatch.setenv("AISOC_TKG_GRAPH_WORKSPACE_KB_ENABLED", "true")
    for tenant in (uuid4(), uuid4()):
        db = AsyncMock()
        user = SimpleNamespace(tenant_id=tenant, explicit_workspace=True, scopes=None, require_permission_db=AsyncMock())
        owner = dict(state=state, ready=state == "ready", id=uuid4(), kb_id=uuid4(), instance="lab", tkg_tenant=str(tenant))
        db.execute.return_value = Mock(mappings=Mock(return_value=Mock(first=Mock(return_value=owner))))
        result = await graph_access(user, db, tenant)
        assert db.execute.await_args.args[1] == {"tenant": tenant}
        if state == "ready":
            assert result.binding.kb_id == owner["kb_id"] and result.binding.source_id is None
        else:
            assert result.error.code == "provisioning_" + state and result.binding is None
