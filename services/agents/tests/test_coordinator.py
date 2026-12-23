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
    monkeypatch.setenv("AISOC_INVESTIGATION_WORKSPACES", '{"' + str(tenant) + '":"reassess"}')
    monkeypatch.setenv("AISOC_INVESTIGATION_COORDINATOR_ENABLED", "1")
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
    assert await queue.admit(pool, second, ready)
    second = await queue.claim(pool, policy, tenant, executor=True)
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
    assert calls == []
    await runtime.process(pool, await queue.claim(pool, policy, tenant, executor=True), policy)
    assert calls == ["automatic"]
    history = Coverage("ready", "updated")
    child = await queue.claim(pool, policy, tenant)
    assert child["parent_id"] == first["id"]
    assert await runtime.previous_claims(child) == []
    await runtime.process(pool, child, policy)
    await runtime.process(pool, await queue.claim(pool, policy, tenant, executor=True), policy)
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
            await c.execute(f"CREATE ROLE {role} NOLOGIN")
            await c.execute("SELECT set_config('aisoc.coordinator_role',$1,true)", role)
            await c.execute((Path(__file__).resolve().parents[2] / "api/scripts/provision_investigation_coordinator.sql").read_text())
            await c.execute((Path(__file__).resolve().parents[2] / "api/scripts/provision_investigation_coordinator.sql").read_text())
            await c.execute(f"SET LOCAL ROLE {role}")
            assert await c.fetchval("SELECT workspace FROM investigation_pick($1,false,2,1)", [tenant]) == tenant
            assert not await c.fetchval("SELECT has_column_privilege('tkg_alert_deliveries','payload','SELECT')")
            assert not await c.fetchval("SELECT has_table_privilege('investigation_events','DELETE')")
            assert not await c.fetchval("SELECT count(*) FROM investigation_intents")
            await queue.scope(c, tenant)
            assert await c.fetchval("SELECT count(*) FROM investigation_intents") == 1
            from app.coordinator.readiness import subjects

            owned = await c.fetchrow("SELECT * FROM investigation_intents")
            await subjects(c, owned)
            await c.execute("UPDATE investigation_intents SET reason='probe'")
            await queue.scope(c, uuid4())
            assert not await c.fetchval("SELECT count(*) FROM investigation_intents")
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
    monkeypatch.setenv("AISOC_PRIVACY_BACKEND", "local")  # Per-test synthetic key and random tenants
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
    async def context_bundle(**kwargs):
        return {"summary_for_llm": "synthetic scoped context"}

    monkeypatch.setattr(orchestrator, "prefetch_context_bundle_dict", context_bundle)
    monkeypatch.setattr(runtime, "notify", noop)
    row = await queue.claim(pool, policy, tenant)
    await runtime.process(pool, row, policy)
    await runtime.process(pool, await queue.claim(pool, policy, tenant, executor=True), policy)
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


def test_workspace_rollout_and_global_kill(monkeypatch):
    demo, other, actor, subject = [uuid4() for _ in range(4)]
    policy = Policy(coordinator_enabled=True, knowledge_gate_enabled=True, workspaces={demo: "gate"})
    assert policy.effective(demo).knowledge_gate_enabled
    assert not policy.effective(other).coordinator_enabled
    assert not Policy(workspaces={demo: "gate"}).effective(demo).coordinator_enabled
    monkeypatch.setenv("AISOC_INVESTIGATION_WORKSPACES", '{"' + str(demo) + '":"gate"}')
    assert signed(monkeypatch, demo, actor, "alert", subject).headers.get("X-Investigation-Approval")
    assert not signed(monkeypatch, other, actor, "alert", subject).headers.get("X-Investigation-Approval")


@pytest.mark.asyncio
async def test_independent_pools_and_workspace_fairness(fixture, monkeypatch):
    pool, tenant, alert, _ = fixture
    other, target = uuid4(), uuid4()
    monkeypatch.setenv("AISOC_INVESTIGATION_WORKSPACES", f'{{"{tenant}":"gate","{other}":"gate"}}')
    await pool.execute("INSERT INTO tenants(id,name,slug) VALUES($1,'Other',$2)", other, str(other))
    await pool.execute("INSERT INTO alerts(id,tenant_id,title,severity) VALUES($1,$2,'other','medium')", target, other)
    policy = Policy(workers=1, evaluators=2, tenant_evaluators=2, workspaces={tenant: "gate", other: "gate"})
    for _ in range(4):
        await verdict(fixture, run_id=uuid4())
    first = await queue.claim(pool, policy)
    await queue.admit(pool, first, Coverage("not_required"))
    executor = await queue.claim(pool, policy, executor=True)
    running = await queue.dispatch(pool, executor, Coverage("not_required"), 60)
    assert running
    await verdict((pool, other, target, uuid4()))
    second = await queue.claim(pool, policy)
    assert second["tenant_id"] == other
    await queue.admit(pool, second, Coverage("not_required"))
    assert not await queue.claim(pool, policy, executor=True)
    claims = await asyncio.gather(*(queue.claim(pool, policy, tenant) for _ in range(3)))
    assert 1 <= sum(bool(c) for c in claims) <= 2
    if sum(bool(c) for c in claims) == 1:
        assert await queue.claim(pool, policy, tenant)
    assert not await queue.claim(pool, policy, tenant)
    await queue.cancel(pool, other, second["id"])


@pytest.mark.asyncio
async def test_live_restricted_workers(fixture, monkeypatch):
    from app.core import cost_telemetry as costs

    pool, tenant, alert, run = fixture
    role = "synthetic_" + uuid4().hex
    script = (Path(__file__).resolve().parents[2] / "api/scripts/provision_investigation_coordinator.sql").read_text()
    async with pool.acquire() as c, c.transaction():
        await c.execute(f"CREATE ROLE {role} NOLOGIN")
        await c.execute("SELECT set_config('aisoc.coordinator_role',$1,true)", role)
        await c.execute(script)
        await c.execute(script)

    async def restrict(c):
        await c.execute(f"SET ROLE {role}")

    connector = uuid4()
    await pool.execute("INSERT INTO connectors(id,tenant_id,name,connector_type) VALUES($1,$2,'fixture','splunk')", connector, tenant)
    await pool.execute("UPDATE alerts SET connector_id=$1,connector_type='splunk' WHERE id=$2", connector, alert)
    await pool.execute(
        """INSERT INTO workspace_tkg_bindings
       (id,tenant_id,instance,kb_id,source_id,tkg_tenant,source_system,source_instance,connector_id,enabled,derived_knowledge)
       VALUES($1,$2,'test',$3,$4,'blue','splunk',$5,$6,true,true)""",
        uuid4(),
        tenant,
        uuid4(),
        uuid4(),
        str(tenant),
        connector,
    )
    started, finish = asyncio.Event(), asyncio.Event()

    async def analyze(row, *args):
        started.set()
        await finish.wait()
        return await result(row)

    async def noop(*args):
        pass

    monkeypatch.setattr(runtime, "investigate", analyze)
    monkeypatch.setattr(runtime, "notify", noop)
    monkeypatch.setattr(runtime, "privacy_enabled", lambda: True)
    monkeypatch.setattr(runtime, "privacy_required", lambda: True)
    monkeypatch.setenv("AISOC_AGENTS_TENANT_SIGNING_KEY", uuid4().hex)
    monkeypatch.setenv("AISOC_INVESTIGATION_SCAN_SECONDS", "1")
    monkeypatch.setenv("AISOC_INVESTIGATION_WORKERS", "1")
    async with asyncpg.create_pool(os.environ["TKG_TEST_CHAIN_DSN"], min_size=1, max_size=4, setup=restrict) as restricted:
        from app.api.investigation_run_store import durable_attempt

        monkeypatch.setattr(ledger, "_COORDINATOR_POOL", restricted)
        assert await ledger.get_pool() is pool
        assert await ledger.coordinator_pool() is restricted
        assert not await restricted.fetchval("SELECT 1 FROM alerts")
        assert await verdict(fixture)
        assert await pool.fetchval("SELECT 1 FROM tkg_knowledge_deliveries WHERE tenant_id=$1 AND record_kind='triage_decision'", tenant)
        assert not await restricted.fetchval("SELECT 1 FROM investigation_events")
        assert not await restricted.fetchval("SELECT has_column_privilege('tkg_knowledge_deliveries','snapshot','INSERT,SELECT')")
        token = durable_attempt.set((restricted, {"id": run, "tenant_id": tenant}))
        try:
            assert await costs._flush_to_db(str(run), str(tenant), [costs.CallRecord("fixture", 1, 2, 3)])
        finally:
            durable_attempt.reset(token)
        actor, case = uuid4(), uuid4()
        await pool.execute(
            """INSERT INTO users(id,tenant_id,email,username,hashed_password)
            VALUES($1,$2,$3,$4,'disabled')""",
            actor,
            tenant,
            str(actor) + "@fixture.invalid",
            str(actor),
        )
        await pool.execute("INSERT INTO workspace_memberships(user_id,tenant_id) VALUES($1,$2)", actor, tenant)
        await pool.execute("INSERT INTO aisoc_cases(id,tenant_id,title) VALUES($1,$2,'test')", case, tenant)
        request = signed(monkeypatch, tenant, actor, "case", case)
        manual_id = await manual.launch(request, str(tenant), "case", str(case))
        async with restricted.acquire() as c, c.transaction():
            await queue.scope(c, tenant)
            manual_row = await c.fetchrow("SELECT * FROM investigation_intents WHERE id=$1", UUID(manual_id))
            assert (await runtime.subjects(c, manual_row))[0] == "test"
            await c.fetch("SELECT * FROM investigation_case_coverage($1,$2)", tenant, case)
            await queue.scope(c, uuid4())
            assert not await c.fetchval("SELECT 1 FROM investigation_members")
            assert not await c.fetchval("SELECT 1 FROM investigation_cases")
        await manual.cancel_requested(signed(monkeypatch, tenant, actor, "cancel", UUID(manual_id)), manual_id)
        tasks = await runtime.start()
        try:
            assert len(tasks) == 3
            async with asyncio.timeout(12):
                await started.wait()
                assert await verdict(fixture, run_id=uuid4())
                while not await pool.fetchval(
                    "SELECT 1 FROM investigation_intents WHERE tenant_id=$1 AND ready_at IS NOT NULL AND execution='waiting'", tenant
                ):
                    await asyncio.sleep(0.05)
                finish.set()
                while await pool.fetchval(
                    "SELECT 1 FROM investigation_intents WHERE tenant_id=$1 AND trigger_kind='automatic' AND execution<>'completed'", tenant
                ):
                    await asyncio.sleep(0.05)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)


@pytest.mark.asyncio
async def test_ready_checkpoint_revalidates_inputs_and_wake(fixture):
    pool, tenant, alert, _ = fixture
    policy = Policy()
    await verdict(fixture)
    first = await queue.claim(pool, policy)
    await runtime.process(pool, first, policy)
    await pool.execute("UPDATE alerts SET title='changed' WHERE id=$1", alert)
    worker = await queue.claim(pool, Policy(), executor=True)
    assert worker["checkpoint_digest"]
    await runtime.process(pool, worker, Policy())
    assert await pool.fetchval("SELECT reason FROM investigation_intents WHERE id=$1", first["id"]) == "revision_changed"
    await pool.execute("UPDATE investigation_intents SET next_attempt=now() WHERE id=$1", first["id"])
    await runtime.process(pool, await queue.claim(pool, policy), policy)
    await pool.execute("UPDATE investigation_intents SET wake=wake+1 WHERE id=$1", first["id"])
    assert not await queue.claim(pool, policy, executor=True)
    assert (await queue.claim(pool, policy))["wake"] == 1


@pytest.mark.asyncio
async def test_attempt_activity_survives_cache_loss_and_rejects_stale_owner(fixture, monkeypatch):
    from app.api import investigation_run_store as cache

    pool, tenant, alert, _ = fixture
    await verdict(fixture)
    policy = Policy()
    await runtime.process(pool, await queue.claim(pool, policy), policy)
    row = await queue.claim(pool, policy, executor=True)
    running = await queue.dispatch(pool, row, Coverage("not_required"), 60)
    run = running["id"]
    token = cache.durable_attempt.set((pool, running))

    async def record(owner=tenant):
        await cache.record_activity(run, owner, "recon", "tool_completed", operation="search_history", outcome="candidates", result_count=2)

    try:
        for _ in range(66):
            await record()
        await record(uuid4())
        await cache.record_activity(run, tenant, "recon", "tool_completed", operation="untrusted")
        assert await queue.publish(pool, running, await result(running), Coverage("not_required"), policy)
        await record()
    finally:
        cache.durable_attempt.reset(token)
    response = await manual.get(signed(monkeypatch, tenant, uuid4(), "alert", alert), str(run))
    events = response["activity"]
    assert [e["sequence"] for e in events] == list(range(3, 67))
    assert events[-1]["outcome"] == "candidates" and events[-1]["result_count"] == 2


@pytest.mark.asyncio
async def test_addendum_compares_verified_facts_only(monkeypatch):
    parent = uuid4()
    previous = [{"claim": "Already known", "citations": ["old"]}]

    async def history(current, assess):
        current.recon.history = {"citations": ["old", "fresh", "unverified"], "citation_evidence": {"old": {}, "fresh": {}}}
        return {
            "historical_claims": [
                previous[0],
                {"claim": "Updated assessment", "citations": ["fresh"]},
                {"claim": "Candidate only", "citations": ["unverified"]},
            ]
        }

    monkeypatch.setattr(runtime.recon, "assess_with_history", history)
    state = InvestigatorState(case_id=str(uuid4()), tenant_id=str(uuid4()))
    revised = await runtime.followup(state, parent, previous)
    assert str(parent) in revised.report_md and "Updated assessment" in revised.report_md
    assert "Already known" not in revised.report_md and "unverified" not in revised.report_md
    assert "confidence unchanged" in revised.report_md


@pytest.mark.asyncio
async def test_paused_workspace_can_drain_without_accepting_new_intents(fixture, monkeypatch):
    pool, tenant, _, _ = fixture
    await verdict(fixture)
    monkeypatch.setenv("AISOC_INVESTIGATION_WORKSPACES", "{}")
    assert not await queue.claim(pool, Policy())
    monkeypatch.setenv("AISOC_INVESTIGATION_WORKSPACES", '{"' + str(tenant) + '":"drain"}')
    assert await verdict(fixture, run_id=uuid4())
    assert await pool.fetchval("SELECT count(*) FROM investigation_intents WHERE tenant_id=$1", tenant) == 1
    assert await queue.claim(pool, Policy())


@pytest.mark.asyncio
@pytest.mark.parametrize("fallback", [False, True])
@pytest.mark.parametrize("child", [False, True])
async def test_uncertain_execution_is_terminal(fixture, monkeypatch, fallback, child):
    from app.runtime.engine import dispatch

    pool, tenant, _, _ = fixture
    policy = Policy()
    await verdict(fixture)
    control = SimpleNamespace(uncertain=False)
    token = dispatch.current.set(control)

    async def interrupted(row, *args):
        if child:
            from app.runtime.engine.operational import workflow_uncertainty
            async def fail_in_child():
                workflow_uncertainty.get()["uncertain"] = True
            await asyncio.create_task(fail_in_child())
        else:
            control.uncertain = True
        if fallback:
            return await result(row)
        raise dispatch.ExecutionError("unavailable")

    monkeypatch.setattr(runtime, "investigate", interrupted)
    try:
        row = await queue.claim(pool, policy, tenant)
        await runtime.process(pool, row, policy)
        await runtime.process(pool, await queue.claim(pool, policy, tenant, executor=True), policy)
        assert await pool.fetchval(
            "SELECT execution='failed' AND reason='unknown_completion' AND owner IS NULL FROM investigation_intents WHERE id=$1", row["id"]
        )
        assert not await pool.fetchval("SELECT 1 FROM investigation_artifacts WHERE run_id=$1", row["id"])
        assert not await queue.claim(pool, policy, tenant)
    finally:
        dispatch.current.reset(token)
