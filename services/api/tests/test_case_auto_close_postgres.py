"""Run only against the migrated synthetic CI database."""
import asyncio
import os
from uuid import uuid4

import asyncpg
import pytest
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from app.workers.case_auto_close import _close_case, _fetch_batch


@pytest.mark.asyncio
async def test_close_rechecks_activity_and_emits_one_revision():
    url = os.getenv("TKG_TEST_CHAIN_DSN")
    if not url:
        pytest.skip("requires migrated disposable database")
    engine = create_async_engine(make_url(url).set(drivername="postgresql+asyncpg"))
    conn = await asyncpg.connect(url)
    tenant, connector, alert, case = [uuid4() for _ in range(4)]
    try:
        async with conn.transaction():
            await conn.execute("INSERT INTO tenants(id,name,slug) VALUES($1,'Fixture',$2)", tenant, str(tenant))
            await conn.execute("""INSERT INTO connectors(id,tenant_id,name,connector_type)
                VALUES($1,$2,'Fixture','splunk')""", connector, tenant)
            await conn.execute("""INSERT INTO workspace_tkg_bindings
                (tenant_id,instance,kb_id,source_id,tkg_tenant,source_system,source_instance,
                 connector_id,enabled,auto_ingest,derived_knowledge,derived_active_since)
                VALUES($1,'fixture',$2,$3,'blue','splunk',$4,$5,true,true,true,now())""",
                tenant, uuid4(), uuid4(), str(connector), connector)
            await conn.execute("""INSERT INTO alerts(id,tenant_id,connector_id,connector_type,title)
                VALUES($1,$2,$3,'splunk','Fixture')""", alert, tenant, connector)
            await conn.execute("""INSERT INTO aisoc_cases(id,tenant_id,title,opened_at,updated_at,alert_ids)
                VALUES($1,$2,'Fixture',now()-interval '30 days',now()-interval '20 days',ARRAY[$3::uuid])""",
                case, tenant, alert)

        async def fetch():
            async with AsyncSession(engine) as db:
                rows = await _fetch_batch(db, days=7, limit=1000)
                return next(row for row in rows if row["id"] == case)

        async def close(row, dry=False):
            async with AsyncSession(engine) as db:
                return await _close_case(db, row, days=7, dry_run=dry)

        first = await fetch()
        assert not await close(first, True)
        await conn.execute("UPDATE aisoc_cases SET updated_at=now() WHERE id=$1", case)
        assert not await close(first)
        await conn.execute("UPDATE aisoc_cases SET updated_at=now()-interval '9 days' WHERE id=$1", case)
        row = await fetch()
        await conn.execute("""UPDATE aisoc_cases SET tags='{"analyst":true}' WHERE id=$1""", case)
        assert sorted(await asyncio.gather(close(row), close(row))) == [False, True]
        assert await conn.fetchval("""SELECT status='closed' AND resolved_at IS NULL
            AND tags @> '{"analyst":true,"auto_closed":true}' FROM aisoc_cases WHERE id=$1""", case)
        assert await conn.fetchval("SELECT count(*) FROM aisoc_case_comments WHERE case_id=$1", case) == 1
        assert await conn.fetch("""SELECT snapshot->>'status' FROM tkg_knowledge_deliveries
            WHERE tenant_id=$1 AND record_id=$2 ORDER BY observed_at""", tenant, case) == [('new',), ('closed',)]
    finally:
        await conn.close()
        await engine.dispose()
