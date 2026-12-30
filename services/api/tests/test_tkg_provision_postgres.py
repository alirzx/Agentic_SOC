"""Opt-in disposable, Unix-socket only. Synthetic representative SOC upgrade."""

import json
import os
from pathlib import Path
from uuid import UUID, uuid4

import asyncpg
import httpx
import pytest
from app.services.tkg.provision import Provisioner, check_role, tick
from app.services.tkg.provision_auth import Failure

SOCKET = os.getenv("SOC_TEST_EMPTY_PG_SOCKET")
pytestmark = pytest.mark.skipif(not SOCKET, reason="requires disposable PostgreSQL Unix socket")


@pytest.mark.asyncio
async def test_provision_restart_and_source_lifecycle(tmp_path, monkeypatch):
    assert Path(SOCKET).is_absolute()
    admin = await asyncpg.connect(host=SOCKET, user="postgres", database="postgres")
    db = "synthetic_" + uuid4().hex
    await admin.execute(f"CREATE DATABASE {db}")
    await admin.close()
    conn = await asyncpg.connect(host=SOCKET, user="postgres", database=db)
    await conn.execute("""
        DO $$ BEGIN IF NOT EXISTS(SELECT FROM pg_roles WHERE rolname='aisoc_app') THEN
          CREATE ROLE aisoc_app NOLOGIN; END IF; END $$;
        CREATE TABLE tenants(id uuid PRIMARY KEY,name text,is_active boolean DEFAULT true);
        CREATE TABLE connectors(id uuid PRIMARY KEY,tenant_id uuid,connector_type text DEFAULT 'splunk',is_enabled boolean DEFAULT true);
        CREATE TABLE alerts(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),tenant_id uuid,connector_id uuid,
          title text,connector_type text, llm_payload jsonb, source_event_ids text[],raw_event jsonb,rule_id text,
          rule_name text,ocsf_class_uid int,case_id uuid,canonical_alert_id uuid,occurrence_count int,
          funnel_stage text,correlation_state text,normalizer_version text,affected_hosts text[],affected_users text[],
          affected_ips text[],disposition text);
        CREATE TABLE correlation_observations(tenant_id uuid,observation_key text,alert_ids uuid[]);
        CREATE TABLE tkg_knowledge_deliveries(id uuid);
    """)
    for table in ("alerts", "connectors", "correlation_observations"):
        await conn.execute(f"""ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;
            ALTER TABLE {table} FORCE ROW LEVEL SECURITY;
            CREATE POLICY tenant_scope ON {table} USING (tenant_id=nullif(current_setting('app.current_tenant_id',true),'')::uuid)""")
    migrations = Path(__file__).parents[1] / "migrations"
    for number in ("094", "095", "101", "103", "123"):
        await conn.execute(next(migrations.glob(number + "_*.sql")).read_text())
    a, b, c, d = uuid4(), uuid4(), uuid4(), uuid4()
    await conn.execute("INSERT INTO tenants(id,name) VALUES($1,'same')", a)
    await conn.execute("INSERT INTO connectors(id,tenant_id) VALUES($1,$2)", c, a)
    await conn.execute("INSERT INTO alerts(tenant_id,connector_id) SELECT $1,$2 FROM generate_series(1,101)", a, c)
    await conn.execute(next(migrations.glob("137_*.sql")).read_text())
    await conn.execute("BEGIN; INSERT INTO tenants(id,name) VALUES(gen_random_uuid(),'rollback'); ROLLBACK")
    assert await conn.fetchval("SELECT count(*) FROM workspace_tkg_provisioning") == 1
    await conn.execute("INSERT INTO tenants(id,name) VALUES($1,'same')", b)
    with pytest.raises(Failure, match="database_role"):
        await check_role(conn)
    role = "fixture_" + uuid4().hex
    await conn.execute(f"CREATE ROLE {role} LOGIN IN ROLE aisoc_tkg_provisioner; SET ROLE {role}")
    await check_role(conn)
    await conn.execute("RESET ROLE")
    key = tmp_path / "admin"
    key.write_text("test-only")
    owners, sources, active = {}, {}, {}
    failed = False
    rotated = False
    conflict = False

    def remote(req):
        nonlocal failed
        parts = req.url.path.split("/")
        if parts[-1] == "tokens":
            info = json.loads(req.content)
            return httpx.Response(200, json={"token": info["scope"] + ("-new" if rotated else ""), "info": dict(info, expires_at="2030")})
        if parts[-1] == "credential":
            token = req.headers["authorization"].split()[1]
            if rotated and not token.endswith("-new"):
                return httpx.Response(401)
            return httpx.Response(200, json={"kb_id": parts[-3], "scope": token.removesuffix("-new")})
        if parts[-2] == "kbs":
            tenant = UUID(parts[-1])
            if conflict and tenant == b:
                return httpx.Response(409, json={"code": "kb_ontology_conflict", "error": "private text"})
            kb = owners.setdefault(tenant, uuid4())
            if not failed:
                failed = True
                raise httpx.ReadTimeout("lost response")
            return httpx.Response(200, json={"kb_id": str(kb), "tenant_id": str(tenant), "workspace_id": str(tenant)})
        connector = UUID(parts[-1])
        tenant = UUID(parts[-3])
        assert str(owners[tenant]) == parts[-6]
        active[connector] = json.loads(req.content)["active"]
        return httpx.Response(
            200,
            json={
                "source_id": str(sources.setdefault(connector, uuid4())),
                "kb_id": str(owners[tenant]),
                "source_system": "splunk",
                "tenant_id": str(tenant),
                "source_instance": str(connector),
                "active": active[connector],
                "ingest_token": "test-only",
            },
        )

    async with httpx.AsyncClient(base_url="https://fixture.invalid", transport=httpx.MockTransport(remote)) as client:
        workspace = uuid4()

        async def run(tenant):
            await conn.execute("UPDATE workspace_tkg_provisioning SET next_attempt='epoch' WHERE tenant_id=$1", tenant)
            await conn.execute("SET ROLE aisoc_tkg_provisioner")
            try:
                assert await tick(conn, Provisioner(client, workspace, key, tmp_path))
            finally:
                await conn.execute("RESET ROLE")
            return await conn.fetchval("SELECT state FROM workspace_tkg_provisioning WHERE tenant_id=$1", tenant)

        assert await run(a) == "retry_scheduled"
        assert await run(a) == "ready"
        assert await run(b) == "ready"
        assert owners[a] != owners[b]
        assert await conn.fetchval("SELECT count(*) FROM tkg_alert_deliveries") == 0
        monkeypatch.setenv("AISOC_TKG_PROVISION_BACKFILL", "true")
        assert await run(a) == "ready"
        assert await conn.fetchval("SELECT count(*) FROM tkg_alert_deliveries") == 100
        await conn.execute("INSERT INTO alerts(tenant_id,connector_id) VALUES($1,$2)", a, c)
        assert await run(a) == "ready"
        assert await conn.fetchval("SELECT count(*) FROM tkg_alert_deliveries") == 102
        await conn.execute("INSERT INTO connectors(id,tenant_id) VALUES($1,$2)", d, a)
        assert await run(a) == "ready"
        assert sources[c] != sources[d]
        await conn.execute("UPDATE connectors SET is_enabled=false WHERE id=$1", c)
        assert await run(a) == "ready"
        assert not active[c] and active[d]
        await conn.execute("DELETE FROM connectors WHERE id=$1", d)
        assert await run(a) == "ready"
        assert not active[d]
        # Rotate both PATs across more bindings than fit in one refresh page.
        extra = [uuid4() for _ in range(9)]
        for connector in extra:
            await conn.execute("INSERT INTO connectors(id,tenant_id) VALUES($1,$2)", connector, a)
            assert await run(a) == "ready"
        rotated = True
        assert await run(a) == "pending"
        assert not await conn.fetchval("SELECT ready FROM workspace_tkg_kbs WHERE tenant_id=$1", a)
        assert await run(a) == "ready"
        for connector in extra:
            assert (tmp_path / "reader" / str(a) / str(sources[connector])).read_text() == "read-new"
        for connector in [c, d, *extra]:
            assert (tmp_path / "diagnostics" / str(a) / str(sources[connector])).read_text() == "receipt_status-new"
        conflict = True
        assert await run(b) == "conflict"
        row = await conn.fetchrow("SELECT * FROM workspace_tkg_provisioning WHERE tenant_id=$1", b)
        assert row["error_code"] == "kb_ontology_conflict"
        await conn.execute("UPDATE workspace_tkg_provisioning SET next_attempt='infinity' WHERE tenant_id=$1", a)
        await conn.execute("UPDATE workspace_tkg_provisioning SET next_attempt='epoch' WHERE tenant_id=$1", b)
        assert not await tick(conn, Provisioner(client, workspace, key, tmp_path))
        conflict = False
        reset = """UPDATE workspace_tkg_provisioning p
            SET state='pending', error_code=NULL, attempts=0,
                revision=p.revision+1, next_attempt=now(), updated_at=now()
            FROM tenants t WHERE t.id=p.tenant_id AND t.is_active
              AND p.tenant_id=$1 AND p.state='conflict' AND p.error_code=$2
              AND p.revision=$3 AND p.lease_id IS NULL AND p.lease_until IS NULL"""
        assert await conn.execute(reset, b, row["error_code"], row["revision"] + 1) == "UPDATE 0"
        assert await conn.execute(reset, b, row["error_code"], row["revision"]) == "UPDATE 1"
        assert await run(b) == "ready"
        await conn.execute("SET ROLE aisoc_tkg_provisioner")
        await conn.execute("SELECT set_config('app.current_tenant_id',$1,false)", str(b))
        assert await conn.fetchval("SELECT count(*) FROM workspace_tkg_kbs") == 1
        assert await conn.fetchval("SELECT count(*) FROM workspace_tkg_bindings") == 0
        assert await conn.fetchval("SELECT count(*) FROM tkg_alert_deliveries") == 0
    await conn.close()
