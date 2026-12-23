"""Replay one synthetic local verdict through the disposable ledger, then read it through the API."""

import asyncio
import json
import os
import secrets
import sys
from urllib.parse import urlparse
from uuid import UUID, uuid4

import asyncpg
import httpx

TENANT = UUID("11111111-1111-1111-1111-111111111111")


async def write(pool, record):
    from app.investigator import ledger

    ledger._POOL = pool
    alert = UUID(record["alert_id"])
    run = UUID(record["run_id"])
    summary = "Synthetic sign-in from 192.0.2.4. No corroborating evidence available."
    await pool.execute("INSERT INTO tenants(id,name,slug) VALUES($1,'Synthetic',$2) ON CONFLICT (id) DO NOTHING", TENANT, str(TENANT))
    await pool.execute("INSERT INTO alerts(id,tenant_id,title,severity) VALUES($1,$2,$3,'high')", alert, TENANT, summary)
    for _ in range(2):
        assert await ledger.persist_auto_triage(
            **{**record, "run_id": run}, tenant_ref=str(TENANT), alert_summary=summary, raw_alert={}, tier="llm", iterations=1
        )
    assert await pool.fetchval("SELECT disposition FROM alerts WHERE id=$1 AND tenant_id=$2", alert, TENANT) == record["verdict"]
    print("PASS ledger and idempotent replay", run)


async def read(pool, record):
    from app.core.security import create_access_token

    url = "http://127.0.0.1:8000/api/v1/investigations/" + str(UUID(record["run_id"]))
    async with httpx.AsyncClient(trust_env=False) as client:
        for tenant in (TENANT, uuid4()):
            user = uuid4()
            await pool.execute(
                "INSERT INTO tenants(id,name,slug) VALUES($1,'Synthetic',$2) ON CONFLICT (id) DO NOTHING", tenant, str(tenant)
            )
            await pool.execute(
                "INSERT INTO users(id,tenant_id,email,username,hashed_password,is_active,role) VALUES($1,$2,$3,$4,$5,true,'soc_analyst')",
                user,
                tenant,
                f"{user}@example.invalid",
                str(user),
                secrets.token_hex(),
            )
            headers = {"Authorization": "Bearer " + create_access_token({"sub": str(user)})}
            for path in ("", "/events", "/replay", "/artifacts", "/timeline"):
                response = await client.get(url + path, headers=headers)
                print(path or "detail", response.status_code)
                if tenant != TENANT:
                    assert response.status_code == 404
                    continue
                assert response.status_code == 200
                data = response.json()
                if not path:
                    assert data["event_count"] == 1 and data["status"] == "completed" and data["total_tokens"] == record["tokens"]
                if path == "/timeline":
                    assert data["case_id"] == record["alert_id"] and len(data["nodes"]) == 1
                if path == "/events":
                    (event,) = data["items"]
                    assert event["kind"] == "triage_verdict" and event["payload"]["model_version"] == record["model_version"]
                    assert event["payload"]["verdict"] == record["verdict"]
        print("PASS authenticated API and cross-tenant isolation")


async def main():
    dsn = os.environ["DATABASE_URL"].replace("postgresql+asyncpg:", "postgresql:")
    if os.getenv("AISOC_ENV") != "test" or urlparse(dsn).hostname != "db" or not __debug__:
        raise SystemExit("disposable project only")
    record = json.load(sys.stdin)
    assert record["model_version"] == "qwen3:1.7b" and record["tokens"] > 0
    async with asyncpg.create_pool(dsn, min_size=1, max_size=2) as pool:
        await {"agents": write, "api": read}[sys.argv[1]](pool, record)


if __name__ == "__main__":
    asyncio.run(main())
