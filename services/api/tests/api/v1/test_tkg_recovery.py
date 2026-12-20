import hashlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from uuid import uuid4

from app.services.tkg import recovery, worker


@pytest.mark.asyncio
@pytest.mark.parametrize(("remote", "local", "apply", "expected"), [
    ("absent", False, False, "eligible"), ("absent", False, True, "recovered"),
    ("accepted", True, True, "recovered"), ("absent", True, True, "conflicting"),
    ("conflict", False, True, "conflicting"), ("old_receiver", False, True, "conflicting"),
    ("binding_changed", False, True, "conflicting"),
])
async def test_selected_frozen_recovery(monkeypatch, remote, local, apply, expected):
    workspace, binding, delivery, record, receipt, kb, source = (uuid4() for _ in range(7))
    payload = b'{"profile":"fixture","record":{}}'
    row = dict(error_code="http_500", producer_projection_version=3, profile="fixture",
               payload=payload, payload_hash=hashlib.sha256(payload).hexdigest(),
               alert_row_id=record, receipt_id=receipt if local else None, last_change=None)
    scope = SimpleNamespace(kb_id=kb, source_id=source, source_system="splunk",
                            source_instance="fixture", tkg_tenant="qa", origin=lambda: "https://example.invalid",
                            credential=lambda role: "synthetic")
    changed = SimpleNamespace(**{**vars(scope), "kb_id": uuid4()})
    monkeypatch.setattr(recovery.Binding, "from_row", MagicMock(side_effect=[scope, changed if remote == "binding_changed" else scope]))
    conn = SimpleNamespace(fetchrow=AsyncMock(return_value=row), fetchval=AsyncMock(return_value=True),
                           execute=AsyncMock(return_value="UPDATE 1"), transaction=MagicMock(return_value=AsyncMock()))
    def respond(request):
        assert request.url.path.endswith("/preview") and request.content == payload
        assert request.headers["X-Soorin-Receipt-Lookup"] == "1"
        result = {"schema_version": "soorin.ingestion-preview.v1", "persistent_writes": False,
                  "canonical_event": {"tenant_id": "qa", "source_system": "splunk", "source_instance": "fixture",
                                      "source_record_id": str(record), "event_type": "security_alert"}}
        if remote != "old_receiver":
            result["receipt_lookup"] = {"state": "absent" if remote == "binding_changed" else remote}
            if remote == "accepted":
                result["receipt_lookup"]["receipt_id"] = str(receipt)
        return httpx.Response(200, json=result)
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as http:
        assert await recovery.recover(conn, http, workspace, binding, delivery, apply=apply, evidence="TEST-1") == expected
    assert conn.fetchrow.await_args_list[0].args[1:] == (workspace, binding, delivery)
    if expected == "recovered":
        update, audit = conn.execute.await_args_list
        assert update.args[4] == ("pending_materialization" if remote == "accepted" else "retry_scheduled")
        assert "tkg_delivery_recovery_audit" in audit.args[0]
    else:
        conn.execute.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(("code", "retry"), [("normalizer_import_failure", True), ("canonical_event_validation_failure", True), ("normalizer_output_limit", False),
                                              ("database_pool_timeout", True), ("untrusted value", True)])
async def test_system_and_record_errors(code, retry):
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda req: httpx.Response(503, json={"code": code}))) as client:
        with pytest.raises(worker.DeliveryError) as failure:
            await worker.request_json(client, "POST", "https://example.invalid", "synthetic")
    assert failure.value.transient is retry
    assert failure.value.code == (code if code != "untrusted value" else "http_503")


@pytest.mark.asyncio
async def test_shutdown_interrupts_idle_wait():
    import asyncio
    from app.services.tkg.shutdown import worker_shutdown, sleep_or_stop
    with worker_shutdown() as stop:
        asyncio.get_running_loop().call_soon(stop.set)
        await asyncio.wait_for(sleep_or_stop(stop, 60), timeout=1)
        assert stop.is_set()


@pytest.mark.asyncio
async def test_diagnostics_cannot_write_or_return_frozen_payload(monkeypatch):
    workspace, binding, delivery, alert, receipt, source, kb = (uuid4() for _ in range(7))
    payload = b'{"message":"synthetic private marker"}'
    row = dict(alert_row_id=alert, state="quarantined", error_code="http_500", payload=payload,
               payload_hash=hashlib.sha256(payload).hexdigest(), producer_projection_version=3, receipt_id=receipt)
    conn = SimpleNamespace(fetchrow=AsyncMock(return_value=row), execute=AsyncMock())
    scope = SimpleNamespace(kb_id=kb, source_id=source, origin=lambda: "https://example.invalid",
                            credential=lambda role: "synthetic-" + role)
    monkeypatch.setattr(recovery.Binding, "from_row", lambda *_: scope)
    def respond(request):
        assert request.method == "GET"
        return httpx.Response(200, json={"receipt_id": str(receipt), "source_id": str(source), "status": "bound"})
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as http:
        report = await recovery.diagnose(conn, http, workspace, binding, delivery)
    assert report["outcome"] == "receipt_confirmed"
    assert report["producer_projection_version"] == 3
    assert "synthetic private marker" not in str(report)
    conn.execute.assert_not_awaited()


@pytest.mark.asyncio
async def test_exact_recovered_receipt_returns_to_polling_only(monkeypatch):
    import json
    import os

    import asyncpg

    from app.services.tkg import reconcile

    url = os.getenv("TKG_TEST_CHAIN_DSN")
    if not url:
        pytest.skip("requires migrated disposable database")
    tenant, connector, binding, alert, receipt, kb, source = [uuid4() for _ in range(7)]
    payload = json.dumps({"profile": recovery.PROFILE, "record": {"alert_row_id": str(alert)}}).encode()
    digest = hashlib.sha256(payload).hexdigest()
    monkeypatch.setenv("AISOC_TKG_ORIGIN_FIXTURE", "https://example.invalid")
    monkeypatch.setattr(recovery.Binding, "credential", lambda self, role: "fixture")
    proof = dict(state="accepted", receipt_id=str(receipt), content_checksum="a" * 64)

    def serve(request):
        if request.method == "GET":
            assert request.url.path.endswith(f"/{receipt}/status")
            return httpx.Response(200, json=dict(status="bound", delivery_state="bound",
                                                 source_id=str(source), receipt_id=str(receipt)))
        assert request.url.path.endswith("/preview") and request.content == payload
        return httpx.Response(200, json=dict(
            schema_version="soorin.ingestion-preview.v1", persistent_writes=False,
            knowledge_base_id=str(kb), source_id=str(source), receipt_lookup=proof,
            canonical_event=dict(tenant_id="blue", source_system="splunk", source_instance=str(connector),
                                 source_record_id=str(alert), event_type="security_alert", content_checksum="a" * 64)))

    async with asyncpg.create_pool(url, min_size=1, max_size=2) as pool, httpx.AsyncClient(
        transport=httpx.MockTransport(serve)
    ) as http, pool.acquire() as conn:
        await conn.execute("INSERT INTO tenants(id,name,slug) VALUES($1,'Fixture',$2)", tenant, str(tenant))
        await conn.execute("""INSERT INTO connectors(id,tenant_id,name,connector_type)
            VALUES($1,$2,'Fixture','splunk')""", connector, tenant)
        await conn.execute("""INSERT INTO workspace_tkg_bindings
            (id,tenant_id,instance,kb_id,source_id,tkg_tenant,source_system,source_instance,connector_id,enabled)
            VALUES($1,$2,'fixture',$3,$4,'blue','splunk',$6,$5,true)""", binding, tenant, kb, source, connector, str(connector))
        delivery = await conn.fetchval("""INSERT INTO tkg_alert_deliveries
            (tenant_id,alert_row_id,binding_id,kb_id,source_id,snapshot,payload,payload_hash,state,receipt_id,error_code)
            VALUES($1,$2,$3,$4,$5,'{"producer_projection_version":3}',$6,$7,'quarantined',$8,
            'materialization_terminal_failure') RETURNING id""", tenant, alert, binding, kb, source, payload, digest, receipt)

        async def run(apply):
            return await recovery.recover(conn, http, tenant, binding, delivery, apply=apply, evidence="QA-1")

        assert await run(True) == "conflicting"
        proof.update(current_bound_document_version=1, content_checksum="b" * 64)
        assert await run(True) == "conflicting"
        proof["content_checksum"] = "a" * 64
        assert await run(False) == "eligible"
        assert await run(True) == "recovered"
        assert await run(True) == "skipped"
        assert await conn.fetchval("""SELECT previous_error FROM tkg_delivery_recovery_audit
            WHERE delivery_id=$1""", delivery) == "materialization_terminal_failure"
        row = await conn.fetchrow("SELECT * FROM tkg_alert_deliveries WHERE id=$1", delivery)
        assert row["state"] == "pending_materialization"
        await reconcile.fetch_status(pool, http, row, reconcile.Settings())
        assert await conn.fetchval("SELECT state FROM tkg_alert_deliveries WHERE id=$1", delivery) == "bound"
