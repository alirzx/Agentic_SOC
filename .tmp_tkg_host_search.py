"""Verify host entity search + wait for queue drain."""
from __future__ import annotations

import json
import time
import urllib.parse
import urllib.request

import paramiko

HOST, USER, PASSWORD = "192.168.0.55", "api", "Tow3e@kmha%$#"
CAO = "5b47e6ac-2191-48cd-b5bc-3dba214d70f3"


def run(c, cmd, timeout=120):
    _, stdout, stderr = c.exec_command(cmd, timeout=timeout)
    out = stdout.read().decode("utf-8", errors="replace")
    return stdout.channel.recv_exit_status(), out, stderr.read().decode("utf-8", errors="replace")


def token():
    login = json.loads(
        urllib.request.urlopen(
            urllib.request.Request(
                f"http://{HOST}:8888/api/v1/auth/login",
                data=json.dumps({"email": "demo@tryaisoc.com", "password": "aisoc-demo"}).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            ),
            timeout=30,
        ).read()
    )
    tok = login["access_token"]
    sw = json.loads(
        urllib.request.urlopen(
            urllib.request.Request(
                f"http://{HOST}:8888/api/v1/auth/select-workspace",
                data=json.dumps({"tenant_id": CAO}).encode(),
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"},
                method="POST",
            ),
            timeout=30,
        ).read()
    )
    return sw["access_token"]


def search(tok, q):
    req = urllib.request.Request(
        f"http://{HOST}:8888/api/v1/tkg/entities?q={urllib.parse.quote(q)}&limit=5",
        headers={"Authorization": f"Bearer {tok}", "X-Tenant-Id": CAO},
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        body = json.loads(r.read().decode())
    ents = body.get("entities") or []
    return body.get("total"), [e.get("name") for e in ents]


def main():
    tok = token()
    for q in ("cao01pw01.cao.ir", "it000.cao.ir", "cao01vw147", "cao.ir", "group policy"):
        total, names = search(tok, q)
        print("search", q, "total=", total, "names=", names)

    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(HOST, username=USER, password=PASSWORD, timeout=30)
    try:
        for i in range(12):
            code, out, _ = run(
                c,
                """docker exec aisoc-demo-api python - <<'PY'
import asyncio, os, asyncpg, json
CAO='5b47e6ac-2191-48cd-b5bc-3dba214d70f3'
async def main():
    url=os.environ['DATABASE_URL'].replace('postgresql+asyncpg://','postgresql://')
    conn=await asyncpg.connect(url)
    try:
        rows=await conn.fetch(\"\"\"SELECT state, count(*)::int n FROM tkg_alert_deliveries WHERE tenant_id=$1::uuid GROUP BY 1 ORDER BY 2 DESC\"\"\", CAO)
        print(json.dumps([dict(r) for r in rows]))
    finally:
        await conn.close()
asyncio.run(main())
PY""",
            )
            print(f"states[{i}]", out.strip())
            # stop when no not_submitted left (quarantine ok)
            if '"not_submitted"' not in out and '"submitting"' not in out:
                break
            time.sleep(20)
        print(run(c, "docker logs aisoc-demo-tkg-reconcile-1 --since 3m 2>&1 | tail -20")[1])
        print(run(c, "docker logs aisoc-demo-tkg-sync-1 --since 1m 2>&1 | tail -15")[1])
    finally:
        c.close()


if __name__ == "__main__":
    main()
