import json
from uuid import uuid4
from unittest.mock import AsyncMock

import httpx
import pytest

from app.services.tkg.provision import Conflict, Provisioner, publish, read_secret


def test_atomic_credential_publication(tmp_path):
    path = tmp_path / "reader" / str(uuid4()) / str(uuid4())
    publish(path, "synthetic-reader-one")
    assert read_secret(path) == "synthetic-reader-one"
    publish(path, "synthetic-reader-two")
    assert read_secret(path) == "synthetic-reader-two"
    assert path.stat().st_mode & 0o007 == 0
    assert list(path.parent.iterdir()) == [path]


@pytest.mark.asyncio
async def test_provisioner_retries_remote_identity_and_publishes_one_reader(tmp_path):
    workspace, tenant, kb = uuid4(), uuid4(), uuid4()
    key = tmp_path / "admin"
    key.write_text("synthetic-admin")
    seen = []

    def upstream(req):
        path = req.url.path
        seen.append((req.method, path))
        if path.endswith(f"/soc/kbs/{tenant}"):
            assert req.headers["authorization"] == "Bearer synthetic-admin"
            return httpx.Response(200, json={"workspace_id": str(tenant), "kb_id": str(kb), "tenant_id": str(tenant)})
        if path.endswith("/me/tokens"):
            return httpx.Response(
                200, json={"token": "synthetic-reader", "info": {"scope": "read", "expires_at": "2030", "kb_ids": [str(kb)]}}
            )
        if path.endswith(f"/kbs/{kb}/soc/credential"):
            assert req.headers["authorization"] == "Bearer synthetic-reader"
            return httpx.Response(200, json={"kb_id": str(kb), "scope": "read"})
        raise AssertionError(path)

    async with httpx.AsyncClient(base_url="https://fixture.invalid", transport=httpx.MockTransport(upstream)) as client:
        p = Provisioner(client, workspace, key, tmp_path / "secrets")
        for _ in range(2):
            result = await p.request("PUT", f"/workspaces/{workspace}/soc/kbs/{tenant}", {"name": "same"})
            assert result["kb_id"] == str(kb)
            assert await p.reader(tenant, kb, kb) == "synthetic-reader"
        assert seen.count(("POST", "/api/v1/me/tokens")) == 1


@pytest.mark.asyncio
async def test_conflicting_workspace_never_calls_remote(tmp_path):
    conn = AsyncMock()
    conn.fetch.return_value = [{"canonical": False}, {"canonical": False}]
    worker = Provisioner(AsyncMock(), uuid4(), tmp_path / "admin", tmp_path)
    with pytest.raises(Conflict):
        await worker.reconcile(conn, uuid4(), "duplicate name")
    worker.http.stream.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("role,scope", [("reader", "read"), ("diagnostics", "receipt_status")])
async def test_expired_pat_replaced_only_after_exact_scope_validation(tmp_path, role, scope):
    tenant, kb = uuid4(), uuid4()
    key = tmp_path / "admin"
    key.write_text("test-only")
    path = tmp_path / role / str(tenant) / str(kb)
    publish(path, "expired")
    wrong = True

    def upstream(req):
        if req.method == "POST":
            assert json.loads(req.content)["scope"] == scope
            return httpx.Response(200, json={"token": "replacement", "info": {"scope": scope, "kb_ids": [str(kb)], "expires_at": "2030"}})
        if req.headers["authorization"] == "Bearer expired":
            return httpx.Response(401)
        return httpx.Response(200, json={"kb_id": str(uuid4() if wrong else kb), "scope": scope})

    async with httpx.AsyncClient(base_url="https://fixture.invalid", transport=httpx.MockTransport(upstream)) as client:
        p = Provisioner(client, uuid4(), key, tmp_path)
        with pytest.raises(Conflict):
            await p.credential(tenant, kb, kb, role, scope)
        assert read_secret(path) == "expired"
        wrong = False
        assert await p.credential(tenant, kb, kb, role, scope) == "replacement"
        assert read_secret(path) == "replacement"


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["Demo", "CAO"])
async def test_adopt_then_disable_legacy_workspace(tmp_path, name):
    tenant, kb, source = uuid4(), uuid4(), uuid4()
    owner = dict(id=source, canonical=True, instance="server55", kb_id=kb, tkg_tenant="legacy")
    legacy = dict(kb_id=kb, source_id=source, source_system="splunk", source_instance="existing", connector_id=None)
    conn = AsyncMock()
    conn.fetch.return_value = [owner]
    conn.fetchrow.return_value = legacy
    worker = Provisioner(AsyncMock(), uuid4(), tmp_path, tmp_path)
    worker.request = AsyncMock(return_value=dict(workspace_id=str(tenant), kb_id=str(kb), tenant_id="legacy"))
    # Stop at the first PAT request, after verifying the adoption response.
    worker.reader = AsyncMock(side_effect=TimeoutError)
    with pytest.raises(TimeoutError):
        await worker.reconcile(conn, tenant, name)
    body = worker.request.await_args.args[2]
    assert body == {
        "name": name,
        "existing": {
            "kb_id": str(kb),
            "source_id": str(source),
            "tenant_id": "legacy",
            "source_system": "splunk",
            "source_instance": "existing",
        },
    }
    conn.execute.assert_not_awaited()
    conn.fetchrow.return_value = owner
    await worker.disable(conn, tenant, name)
    assert worker.request.await_args.args[2]["active"] is False
    assert "ready=false" in conn.execute.await_args.args[0]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "payload", "expected"),
    [
        (404, {"code": "kb_ontology_conflict"}, "remote_not_found"),
        (409, {"code": "kb_ontology_conflict", "error": "private text"}, "kb_ontology_conflict"),
        (409, {"code": "private text"}, "remote_conflict"),
        (409, {"code": ["kb_ontology_conflict"]}, "remote_conflict"),
        (409, {"error": "x" * 5000}, "remote_conflict"),
    ],
)
async def test_remote_conflict_diagnostics(tmp_path, status, payload, expected):
    def remote(_request):
        return httpx.Response(status, json=payload)

    async with httpx.AsyncClient(base_url="https://fixture.invalid", transport=httpx.MockTransport(remote)) as client:
        worker = Provisioner(client, uuid4(), tmp_path, tmp_path)
        with pytest.raises(Conflict) as exc:
            await worker.request("PUT", "/fixture", token="synthetic")
        assert str(exc.value) == expected
