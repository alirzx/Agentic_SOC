"""Small synthetic fixtures. Integration tests require an explicitly migrated disposable DB."""

import asyncio
import os
import runpy
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID, uuid4

import asyncpg
import pytest
import pytest_asyncio
from app.coordinator import manual, queue, runtime
from app.coordinator.intents import Denied, Policy, from_verdict
from app.coordinator.readiness import Coverage, decide, validate
from app.investigator import ledger
from app.investigator.state import InvestigatorState, StepKind
from fastapi import HTTPException
from starlette.requests import Request


@pytest_asyncio.fixture
async def fixture(monkeypatch):
    url = os.getenv("TKG_TEST_CHAIN_DSN")
    if not url:
        pytest.skip("requires migrated disposable database")
    tenant, alert, run = uuid4(), uuid4(), uuid4()
    async with asyncpg.create_pool(url, min_size=1, max_size=3) as pool:
        monkeypatch.setattr(ledger, "_POOL", pool)
        await pool.execute("INSERT INTO tenants(id,name,slug) VALUES($1,'Queue',$2)", tenant, str(tenant))
        await pool.execute("INSERT INTO alerts(id,tenant_id,title,severity) VALUES($1,$2,'test','high')", alert, tenant)
        yield pool, tenant, alert, run
        await pool.execute(
            """UPDATE investigation_intents SET execution='cancelled',owner=NULL,lease_until=NULL
             WHERE tenant_id=$1 AND execution NOT IN ('completed','failed','cancelled')""",
            tenant,
        )


async def verdict(fixture, **changes):
    pool, tenant, alert, run = fixture
    opts = {
        "run_id": run,
        "alert_id": str(alert),
        "tenant_ref": str(tenant),
        "alert_summary": "test",
        "raw_alert": {},
        "tier": "deterministic",
        "verdict": "true_positive",
        "confidence": 0.8,
        "rationale": "test",
        "coordinate": True,
    }
    return await ledger.persist_auto_triage(**(opts | changes))


@pytest.mark.asyncio
async def test_transactional_verdict(fixture, monkeypatch):
    pool, tenant, alert, run = fixture

    async def crash(*args):
        raise RuntimeError("interrupted")

    with monkeypatch.context() as m:
        m.setattr("app.coordinator.intents.from_verdict", crash)
        with pytest.raises(ledger.LedgerPersistError):
            await verdict(fixture)
    assert not await pool.fetchval("SELECT 1 FROM investigation_events WHERE run_id=$1", run)
    assert await verdict(fixture)
    assert await verdict(fixture, verdict="benign")
    assert await pool.fetchval("SELECT count(*) FROM investigation_intents WHERE tenant_id=$1", tenant) == 1
    assert await pool.fetchval("SELECT count(*) FROM investigation_events WHERE run_id=$1", run) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("tier", ["cached", "memory", "override", "llm"])
async def test_no_suppressed_intent(fixture, tier):
    assert await verdict(fixture, tier=tier, auto_closed=tier == "llm")
    assert not await fixture[0].fetchval("SELECT 1 FROM investigation_intents WHERE tenant_id=$1", fixture[1])


@pytest.mark.asyncio
async def test_scoped_repair(fixture):
    pool, tenant, alert, run = fixture
    assert await verdict(fixture, coordinate=False)
    async with pool.acquire() as conn, conn.transaction():
        ident = await from_verdict(conn, tenant, run, alert, Policy())
        assert ident and await from_verdict(conn, tenant, run, alert, Policy()) == ident


async def result(row):
    state = InvestigatorState(
        run_id=row["id"],
        case_id=str(row["subject_id"]),
        tenant_id=str(row["tenant_id"]),
        status="completed",
        report_md="synthetic",
        report_md_fa="آزمایش",
    )
    state.log(StepKind.REPORT, "fixture", "done")
    return state


@pytest.mark.asyncio
async def test_lease_fence_terminal_and_duplicate(fixture):
    pool, tenant, alert, _ = fixture
    policy = Policy()
    await verdict(fixture)
    first = await queue.claim(pool, policy, tenant)
    assert first["tenant_id"] == tenant
    assert not await queue.claim(pool, policy, tenant)
    await pool.execute("UPDATE investigation_intents SET lease_until=now(),next_attempt=now() WHERE id=$1", first["id"])
    second = await queue.claim(pool, policy, tenant)
    assert not await queue.renew(pool, first, policy)
    ready = Coverage("ready", "current")
    assert not await queue.dispatch(pool, first, ready, 30)
    running = await queue.dispatch(pool, second, ready, 30)
    assert await queue.renew(pool, running, policy)
    state = await result(running)
    assert not await queue.publish(pool, first, state, ready, policy)
    assert await queue.publish(pool, running, state, ready, policy)
    assert not await queue.publish(pool, running, state, ready, policy)
    assert not await queue.cancel(pool, tenant, running["id"])
    assert await pool.fetchval("SELECT count(*) FROM investigation_artifacts WHERE run_id=$1", running["id"]) == 2


@pytest.mark.asyncio
async def test_wake_between_check_and_wait(fixture):
    pool, tenant, alert, _ = fixture
    policy = Policy()
    await verdict(fixture)
    row = await queue.claim(pool, policy, tenant)
    binding, kb, source = uuid4(), uuid4(), uuid4()
    await pool.execute(
        """INSERT INTO workspace_tkg_bindings
       (id,tenant_id,instance,kb_id,source_id,tkg_tenant,source_system,source_instance)
       VALUES($1,$2,'test',$3,$4,'blue','splunk',$5)""",
        binding,
        tenant,
        kb,
        source,
        str(tenant),
    )
    await pool.execute(
        """INSERT INTO tkg_alert_deliveries
       (tenant_id,alert_row_id,binding_id,kb_id,source_id,state,receipt_id)
       VALUES($1,$2,$3,$4,$5,'bound',$6)""",
        tenant,
        alert,
        binding,
        kb,
        source,
        uuid4(),
    )
    assert not await queue.dispatch(pool, row, Coverage("pending"), 30)
    await queue.release(pool, row, "waiting", "pending", "pending", policy)
    claimed = await queue.claim(pool, policy, tenant)
    assert claimed["id"] == row["id"] and claimed["wake"] == 1
    assert not await queue.cancel(pool, uuid4(), row["id"])
    assert await queue.cancel(pool, tenant, row["id"])
    assert not await queue.renew(pool, claimed, policy)


@pytest.mark.asyncio
async def test_no_waiter_slot_and_one_followup(fixture, monkeypatch):
    pool, tenant, alert, _ = fixture
    policy = Policy(coordinator_enabled=True, knowledge_gate_enabled=True, reassessment_enabled=True)
    await verdict(fixture)
    history = Coverage("pending")
    calls = []

    async def probe(*args):
        assert pool.get_idle_size() == pool.get_size()
        return history

    async def execute(row, *args):
        calls.append(row["trigger_kind"])
        return await result(row)

    async def noop(*args):
        pass

    monkeypatch.setattr(runtime, "observe", probe)
    monkeypatch.setattr(runtime, "investigate", execute)
    monkeypatch.setattr(runtime, "notify", noop)
    first = await queue.claim(pool, policy, tenant)
    await runtime.process(pool, first, policy)
    assert not calls
    assert await pool.fetchval("SELECT execution FROM investigation_intents WHERE id=$1", first["id"]) == "waiting"
    await pool.execute("UPDATE investigation_intents SET next_attempt=now(),knowledge_deadline=now() WHERE id=$1", first["id"])
    await runtime.process(pool, await queue.claim(pool, policy, tenant), policy)
    assert calls == ["automatic"]
    history = Coverage("ready", "updated")
    child = await queue.claim(pool, policy, tenant)
    assert child["parent_id"] == first["id"]
    await runtime.process(pool, child, policy)
    assert calls == ["automatic", "reassessment"]
    assert not await queue.claim(pool, policy, tenant)


@pytest.mark.parametrize(
    "status,expired,decision",
    [
        ("ready", False, "running"),
        ("pending", False, "waiting"),
        ("pending", True, "running"),
        ("unavailable", False, "waiting"),
        ("quarantined", False, "running"),
        ("unrouted", False, "running"),
        ("ambiguous", True, "failed"),
        ("superseded", True, "failed"),
        ("unauthorized", True, "failed"),
    ],
)
def test_policy(status, expired, decision):
    assert decide(Coverage(status), expired, False) == decision


def signed(monkeypatch, tenant, actor, kind, subject, nonce=None):
    monkeypatch.setenv("AISOC_AGENTS_TENANT_SIGNING_KEY", "x" * 40)
    monkeypatch.setenv("AISOC_INVESTIGATION_COORDINATOR_ENABLED", "1")
    auth = runpy.run_path(str(Path(__file__).resolve().parents[2] / "api/app/services/agents_tenant_auth.py"))
    user = SimpleNamespace(user_id=actor, tenant_id=tenant, explicit_workspace=True, scopes=None)
    headers = auth["signed_tenant_headers"](tenant)
    headers.update(auth["investigation_approval"](user, kind, subject, nonce, True))
    headers["X-AiSOC-TKG-Grant"] = auth["tkg_grant"](tenant, subject, case=kind == "case")
    return Request({"type": "http", "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()]})


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["alert", "case"])
async def test_manual_approval_retry_revoke_cancel(fixture, monkeypatch, kind):
    pool, tenant, alert, _ = fixture
    actor, nonce = uuid4(), uuid4()
    await pool.execute(
        """INSERT INTO users(id,tenant_id,email,username,hashed_password)
        VALUES($1,$2,$3,$4,'disabled')""",
        actor,
        tenant,
        str(actor) + "@fixture.invalid",
        str(actor),
    )
    await pool.execute("INSERT INTO workspace_memberships(user_id,tenant_id) VALUES($1,$2)", actor, tenant)
    subject = alert
    if kind == "case":
        subject = uuid4()
        await pool.execute("INSERT INTO aisoc_cases(id,tenant_id,title) VALUES($1,$2,'test')", subject, tenant)
    req = signed(monkeypatch, tenant, actor, kind, subject, nonce)

    async def launch(request):
        return await manual.launch(request, str(tenant), kind, str(subject))

    with pytest.raises(HTTPException):
        await launch(signed(monkeypatch, tenant, actor, kind, uuid4()))
    first, second = await asyncio.gather(launch(req), launch(req))
    assert first == second
    assert (await manual.get(req, first))["status"] == "running"
    assert not await manual.get(signed(monkeypatch, uuid4(), actor, kind, subject), first)
    with pytest.raises(HTTPException):
        await manual.cancel_requested(req, first)
    await manual.cancel_requested(signed(monkeypatch, tenant, actor, "cancel", UUID(first)), first)
    assert (await manual.get(req, first))["status"] == "cancelled"
    later = await launch(signed(monkeypatch, tenant, actor, kind, subject))
    row = await queue.claim(pool, Policy(), tenant)
    await verdict(fixture)
    assert row["expired"] and str(row["id"]) == later
    await runtime.snapshot(pool, row)
    await pool.execute("DELETE FROM workspace_memberships WHERE user_id=$1", actor)
    with pytest.raises(Denied):
        await queue.renew(pool, row, Policy())
    await runtime.process(pool, row, Policy())
    assert (await manual.get(req, later))["error"] == "authority_revoked"
    assert (await queue.claim(pool, Policy(), tenant))["trigger_kind"] == "automatic"


@pytest.mark.asyncio
async def test_due_role_scope_and_lease(fixture):
    pool, tenant, alert, _ = fixture
    await verdict(fixture)
    role = "synthetic_" + uuid4().hex
    async with pool.acquire() as c:
        tx = c.transaction()
        await tx.start()
        try:
            assert not await c.fetchval("SELECT has_function_privilege('aisoc_app','investigation_due_tenant()','EXECUTE')")
            await c.execute(f"CREATE ROLE {role} NOLOGIN; GRANT INSERT ON investigation_runs TO {role}")
            await c.execute("SELECT set_config('aisoc.coordinator_role',$1,true)", role)
            await c.execute((Path(__file__).resolve().parents[2] / "api/scripts/provision_investigation_coordinator.sql").read_text())
            await c.execute(f"SET LOCAL ROLE {role}")
            assert await c.fetchval("SELECT investigation_due_tenant()") is not None
            assert not await c.fetchval("SELECT count(*) FROM investigation_intents")
            await queue.scope(c, tenant)
            assert await c.fetchval("SELECT count(*) FROM investigation_intents") == 1
            assert not await c.fetchval("SELECT has_column_privilege('investigation_intents','actor_id','UPDATE')")
        finally:
            await tx.rollback()


def test_reader_shape_and_optional_semantics():
    b = SimpleNamespace(id=uuid4(), kb_id=uuid4(), source_id=uuid4(), tkg_tenant="blue")
    receipt = uuid4()
    doc = {
        "schema_version": "soorin.alert-readiness.v1",
        "knowledge_base_id": str(b.kb_id),
        "source_id": str(b.source_id),
        "receipt_id": str(receipt),
        "tenant_id": "blue",
        "status": "ready",
        "document_version": 3,
        "graph_ready": True,
        "observed_at": "2026-03-01T12:00:00Z",
        "root_id": str(uuid4()),
        "typed_facts_ready": None,
        "semantic_index_ready": False,
    }
    assert validate(doc, b, receipt)[1][2] == 3
    with pytest.raises(Denied):
        validate(doc, b, uuid4())
    assert validate(dict(doc, document_version=True), b, receipt)[0] == "unavailable"


@pytest.mark.asyncio
async def test_bound_before_verdict_and_protected_execution(fixture, monkeypatch):
    from app.integrations.tkg.tools import Session, grant
    from app.investigator import orchestrator
    from app.privacy.context import current_privacy_gateway

    pool, tenant, alert, _ = fixture
    policy = Policy(coordinator_enabled=True, knowledge_gate_enabled=True)
    for k in ("AISOC_LLM_PRIVACY_ENABLED", "AISOC_LLM_PRIVACY_REQUIRED", "AISOC_TKG_RECON_ENABLED"):
        monkeypatch.setenv(k, "1")
    monkeypatch.setenv("AISOC_PRIVACY_TOKEN_KEY", "z" * 40)
    binding, kb, source, connector, receipt, root = [uuid4() for _ in range(6)]
    await pool.execute("INSERT INTO connectors(id,tenant_id,name,connector_type) VALUES($1,$2,'fixture','splunk')", connector, tenant)
    await pool.execute("UPDATE alerts SET connector_id=$1,connector_type='splunk' WHERE id=$2", connector, alert)
    await pool.execute(
        """INSERT INTO workspace_tkg_bindings
       (id,tenant_id,instance,kb_id,source_id,tkg_tenant,source_system,source_instance,connector_id,enabled)
       VALUES($1,$2,'test',$3,$4,'blue','splunk',$5,$6,true)""",
        binding,
        tenant,
        kb,
        source,
        str(tenant),
        connector,
    )
    await pool.execute(
        """INSERT INTO tkg_alert_deliveries
       (tenant_id,alert_row_id,binding_id,kb_id,source_id,state,receipt_id)
       VALUES($1,$2,$3,$4,$5,'bound',$6)
       ON CONFLICT DO NOTHING""",
        tenant,
        alert,
        binding,
        kb,
        source,
        receipt,
    )
    await pool.execute("UPDATE tkg_alert_deliveries SET state='bound',receipt_id=$1 WHERE tenant_id=$2", receipt, tenant)
    await verdict(fixture)
    calls = []

    async def post(self, b, path, body):
        assert path == "knowledge/readiness" and body["alert_id"] == str(alert)
        await self.require_enabled(b)
        calls.append(path)
        return {
            "schema_version": "soorin.alert-readiness.v1",
            "knowledge_base_id": str(kb),
            "source_id": str(source),
            "receipt_id": str(receipt),
            "tenant_id": "blue",
            "status": "ready",
            "document_version": 1,
            "graph_ready": True,
            "observed_at": "2026-03-01T12:00:00Z",
            "root_id": str(root),
        }

    async def invoke(data):
        assert pool.get_size() == pool.get_idle_size()
        assert str(current_privacy_gateway().tenant_id) == str(tenant)
        assert grant.get() == (tenant, alert)
        calls.append("model")
        return dict(data, status="completed", report_md="synthetic", report_html="<p>synthetic</p>")

    async def noop(*args, **kwargs):
        return {}

    monkeypatch.setattr(Session, "post", post)
    monkeypatch.setattr(orchestrator, "_build_graph", lambda: SimpleNamespace(ainvoke=invoke))
    monkeypatch.setattr(orchestrator, "prefetch_context_bundle_dict", noop)
    monkeypatch.setattr(runtime, "notify", noop)
    row = await queue.claim(pool, policy, tenant)
    await runtime.process(pool, row, policy)
    assert calls == ["knowledge/readiness"] * 2 + ["model"]
    assert not grant.get()
    request = signed(monkeypatch, tenant, uuid4(), "alert", alert)
    loaded = await manual.get(request, str(row["id"]))
    assert loaded["status"] == "completed" and loaded["report_html"] == "<p>synthetic</p>"
    await verdict(fixture, run_id=uuid4())
    await pool.execute("UPDATE workspace_tkg_bindings SET enabled=false WHERE id=$1", binding)
    disabled = await queue.claim(pool, policy, tenant)
    assert disabled
    with pytest.raises(Denied):
        await runtime.snapshot(pool, disabled)


@pytest.mark.asyncio
async def test_partial_coverage_is_in_signed_reports(monkeypatch):
    from app.coordinator.intents import partial_history
    from app.investigator import report_writer_agent as writer

    def offline(*args, **kwargs):
        raise RuntimeError("offline")

    async def translation(**kwargs):
        return "آزمون"

    monkeypatch.setattr(writer, "make_chat_model", offline)
    monkeypatch.setattr(writer, "write_persian_soc_report", translation)
    token = partial_history.set(True)
    try:
        data = await writer.run_report_writer(InvestigatorState(case_id="synthetic").to_dict())
    finally:
        partial_history.reset(token)
    metadata = data["audit_log"][-1]["metadata"]
    assert "coverage is incomplete" in data["report_md"] and "پوشش تاریخی ناقص" in data["report_md_fa"]
    assert metadata["report_hash"] == writer.sha256_of(data["report_md"])
    assert metadata["report_hash_fa"] == writer.sha256_of(data["report_md_fa"])


@pytest.mark.asyncio
async def test_expired_queue_and_critical_policy(fixture):
    pool, tenant, alert, _ = fixture
    await pool.execute("UPDATE alerts SET severity='critical' WHERE id=$1", alert)
    await verdict(fixture)
    await pool.execute("UPDATE investigation_intents SET queue_deadline=now() WHERE tenant_id=$1", tenant)
    row = await queue.claim(pool, Policy(), tenant)
    assert row["expired"] and row["too_late"]
    await runtime.process(pool, row, Policy())
    assert await pool.fetchval("SELECT reason FROM investigation_intents WHERE id=$1", row["id"]) == "budget_exhausted"


@pytest.mark.asyncio
async def test_global_admission_and_bounded_retry(fixture, monkeypatch):
    pool, tenant, alert, _ = fixture
    policy = Policy()
    await verdict(fixture)
    # Force a known synthetic row to the front of the disposable test queue.
    await pool.execute("UPDATE investigation_intents SET next_attempt=now()-interval '10 days' WHERE tenant_id=$1", tenant)
    row = await queue.claim(pool, policy)
    assert row["tenant_id"] == tenant

    async def unavailable(*args):
        raise RuntimeError("synthetic")

    monkeypatch.setattr(runtime, "snapshot", unavailable)
    await runtime.process(pool, row, policy)
    assert not await queue.claim(pool, policy, tenant)
    await pool.execute("UPDATE investigation_intents SET next_attempt=now() WHERE tenant_id=$1", tenant)
    await runtime.process(pool, await queue.claim(pool, policy, tenant), policy)
    assert await pool.fetchval("SELECT execution FROM investigation_intents WHERE id=$1", row["id"]) == "failed"


@pytest.mark.asyncio
async def test_followup_validates_citations_and_never_uses_other_stages(monkeypatch):
    from app.integrations.tkg.tools import grant

    tenant, alert = uuid4(), uuid4()
    state = InvestigatorState(case_id=str(alert), tenant_id=str(tenant))
    ref = f"{uuid4()}/{uuid4()}"

    async def history(current, assess):
        current.recon.history = {"citations": [ref], "citation_evidence": {ref: {}}}
        return {"historical_claims": [{"claim": "reviewed", "citations": [ref]}, {"claim": "invented", "citations": ["missing"]}]}

    monkeypatch.setattr(runtime.recon, "assess_with_history", history)
    token = grant.set((tenant, alert))
    try:
        result = await runtime.followup(state)
    finally:
        grant.reset(token)
    assert "reviewed" in result.report_md and "invented" not in result.report_md
    assert [entry.kind for entry in result.audit_log] == [StepKind.RECON, StepKind.REPORT]


def test_coordinator_configuration():
    with pytest.raises(ValueError):
        Policy(knowledge_gate_enabled=True)
    with pytest.raises(ValueError):
        Policy(coordinator_enabled=True, reassessment_enabled=True)
    with pytest.raises(ValueError):
        Policy(lease_seconds=30, heartbeat_seconds=15)


@pytest.mark.asyncio
async def test_case_root_wakes_only_once_for_duplicate_receipt(fixture, monkeypatch):
    pool, tenant, alert, _ = fixture
    actor, case, binding, kb, source, connector, receipt = [uuid4() for _ in range(7)]
    await pool.execute(
        """INSERT INTO users(id,tenant_id,email,username,hashed_password)
        VALUES($1,$2,$3,$4,'disabled')""",
        actor,
        tenant,
        str(actor) + "@fixture.invalid",
        str(actor),
    )
    await pool.execute("INSERT INTO workspace_memberships(user_id,tenant_id) VALUES($1,$2)", actor, tenant)
    await pool.execute("INSERT INTO connectors(id,tenant_id,name,connector_type) VALUES($1,$2,'fixture','splunk')", connector, tenant)
    await pool.execute("INSERT INTO aisoc_cases(id,tenant_id,title) VALUES($1,$2,'fixture')", case, tenant)
    await pool.execute("UPDATE alerts SET connector_id=$1,case_id=$2 WHERE id=$3", connector, case, alert)
    await pool.execute(
        """INSERT INTO workspace_tkg_bindings
       (id,tenant_id,instance,kb_id,source_id,tkg_tenant,source_system,source_instance,connector_id,enabled)
       VALUES($1,$2,'test',$3,$4,'blue','splunk',$5,$6,true)""",
        binding,
        tenant,
        kb,
        source,
        str(tenant),
        connector,
    )
    req = signed(monkeypatch, tenant, actor, "case", case)
    await manual.launch(req, str(tenant), "case", str(case))
    policy = Policy()
    row = await queue.claim(pool, policy, tenant)
    _, _, roots = await runtime.snapshot(pool, row)
    assert roots[0]["alert_id"] == alert
    await pool.execute(
        """INSERT INTO tkg_alert_deliveries
       (tenant_id,alert_row_id,binding_id,kb_id,source_id,state,receipt_id)
       VALUES($1,$2,$3,$4,$5,'bound',$6)""",
        tenant,
        alert,
        binding,
        kb,
        source,
        receipt,
    )
    await pool.execute("UPDATE tkg_alert_deliveries SET state='bound' WHERE tenant_id=$1", tenant)
    await queue.release(pool, row, "waiting", "pending", "pending", policy)
    assert (await queue.claim(pool, policy, tenant))["wake"] == 1
