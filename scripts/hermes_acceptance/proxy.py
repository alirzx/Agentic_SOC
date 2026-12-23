"""Authenticated signed API-to-Agents conversation list on the isolated acceptance database."""

import asyncio
import os
import secrets
from urllib.parse import urlparse
from uuid import uuid4

import asyncpg
import httpx
from app.core.security import create_access_token


async def main():
    dsn = os.environ["DATABASE_URL"].replace("postgresql+asyncpg:", "postgresql:")
    assert os.environ["AISOC_ENV"] == "test" and urlparse(dsn).hostname == "db"
    db = await asyncpg.connect(dsn)
    tenant, user = uuid4(), uuid4()
    try:
        async with db.transaction():
            await db.execute("INSERT INTO tenants(id,name,slug) VALUES($1,'Synthetic',$2)", tenant, str(tenant))
            await db.execute(
                "INSERT INTO users(id,tenant_id,email,username,hashed_password,is_active) VALUES($1,$2,$3,$4,$5,true)",
                user,
                tenant,
                f"{user}@example.invalid",
                str(user),
                secrets.token_hex(),
            )
    finally:
        await db.close()
    token = create_access_token({"sub": str(user)})
    url = "http://127.0.0.1:8000/api/v1/agent-llm/copilot/conversations"
    async with httpx.AsyncClient(trust_env=False) as client:
        denied = await client.get(url)
        assert denied.status_code in (401, 403), denied.status_code
        allowed = await client.get(url, headers={"Authorization": "Bearer " + token})
        assert allowed.status_code == 200 and allowed.json()["conversations"] == [], allowed.status_code
        print("PASS signed proxy", denied.status_code, allowed.status_code)


asyncio.run(main())
