"""Verify newest CAO alerts are searchable; heal sync; backfill missing deliveries."""
from __future__ import annotations

import json
import time
import urllib.parse
import urllib.request

import paramiko

HOST, USER, PASSWORD = "192.168.0.55", "api", "Tow3e@kmha%$#"
CAO = "5b47e6ac-2191-48cd-b5bc-3dba214d70f3"


def run(c, cmd, timeout=300):
    _, stdout, stderr = c.exec_command(cmd, timeout=timeout)
    out = stdout.read().decode("utf-8", errors="replace")
    err = stderr.read().decode("utf-8", errors="replace")
    code = stdout.channel.recv_exit_status()
    return code, out, err


def api(path, token, method="GET", body=None, tenant=CAO):
    data = None if body is None else json.dumps(body).encode()
    headers = {"Authorization": f"Bearer {token}", "X-Tenant-Id": tenant}
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"http://{HOST}:8888{path}", data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.status, json.loads(r.read().decode())


def main():
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(HOST, username=USER, password=PASSWORD, timeout=30)
    try:
        print("=== sync health ===")
        print(run(c, "docker inspect aisoc-demo-tkg-sync-1 --format '{{.State.Status}} {{.State.Running}} {{.RestartCount}} {{.State.StartedAt}}'")[1])
        print(run(c, "docker logs aisoc-demo-tkg-sync-1 --since 2m 2>&1 | tail -40")[1])

        py = f"""
import asyncio, os, asyncpg, json
CAO='{CAO}'
async def main():
    url=os.environ['DATABASE_URL'].replace('postgresql+asyncpg://','postgresql://')
    conn=await asyncpg.connect(url)
    try:
        newest=await conn.fetch('''
          SELECT a.id::text, a.title, a.created_at, d.state, d.receipt_status, d.error_code,
                 d.updated_at AS delivery_updated
            FROM alerts a
            LEFT JOIN tkg_alert_deliveries d ON d.alert_row_id=a.id
           WHERE a.tenant_id=$1::uuid
           ORDER BY a.created_at DESC LIMIT 15
        ''', CAO)
        print('newest_alerts:')
        for r in newest:
            print(json.dumps({{k: (v.isoformat() if hasattr(v,'isoformat') else v) for k,v in dict(r).items()}}, ensure_ascii=False))

        states=await conn.fetch('''
          SELECT d.state, count(*)::int AS n
            FROM tkg_alert_deliveries d WHERE d.tenant_id=$1::uuid
           GROUP BY 1 ORDER BY 2 DESC
        ''', CAO)
        print('delivery_states', [dict(r) for r in states])

        pending=await conn.fetchval('''
          SELECT count(*) FROM tkg_alert_deliveries
           WHERE tenant_id=$1::uuid AND state IN ('not_submitted','retry_scheduled','submitting','pending_materialization')
        ''', CAO)
        print('pending_or_inflight', pending)

        missing=await conn.fetch('''
          SELECT a.id::text, a.title, a.created_at::text
            FROM alerts a
           WHERE a.tenant_id=$1::uuid
             AND NOT EXISTS (SELECT 1 FROM tkg_alert_deliveries d WHERE d.alert_row_id=a.id)
           ORDER BY a.created_at DESC LIMIT 5
        ''', CAO)
        print('missing_sample', [dict(r) for r in missing])

        # enqueue missing via SQL function
        enq=await conn.fetchval('''
          WITH missing AS (
            SELECT a.id FROM alerts a
             WHERE a.tenant_id=$1::uuid
               AND NOT EXISTS (SELECT 1 FROM tkg_alert_deliveries d WHERE d.alert_row_id=a.id)
             ORDER BY a.id LIMIT 250
          )
          SELECT count(*) FROM (
            SELECT tkg_enqueue(a,b)
              FROM alerts a
              JOIN workspace_tkg_bindings b
                ON (a.tenant_id,a.connector_id)=(b.tenant_id,b.connector_id) AND b.enabled
              JOIN missing m ON m.id=a.id
          ) q
        ''', CAO)
        print('enqueued_missing', enq)

        remaining=await conn.fetchval('''
          SELECT count(*) FROM alerts a
           WHERE a.tenant_id=$1::uuid
             AND NOT EXISTS (SELECT 1 FROM tkg_alert_deliveries d WHERE d.alert_row_id=a.id)
        ''', CAO)
        print('still_missing', remaining)
    finally:
        await conn.close()
asyncio.run(main())
"""
        sftp = c.open_sftp()
        with sftp.file("/tmp/tkg_verify.py", "w") as f:
            f.write(py)
        sftp.close()
        print("=== newest + backfill enqueue ===")
        print(run(c, "docker cp /tmp/tkg_verify.py aisoc-demo-api:/tmp/tkg_verify.py && docker exec aisoc-demo-api python /tmp/tkg_verify.py")[1])

        # If sync still flapping, recreate on demo network with DNS fix
        code, logs, _ = run(c, "docker logs aisoc-demo-tkg-sync-1 --since 90s 2>&1 | tail -20")
        if "gaierror" in logs or "connection is closed" in logs:
            print("=== sync still unhealthy; recreate ===")
            print(run(c, f"cd {REPO if False else '/home/api/Agentic_SOC'} && docker compose -f docker-compose.demo.yml -f infra/compose/docker-compose.tkg.yml up -d --force-recreate --no-deps tkg-sync tkg-reconcile 2>&1 | tail -30")[1])
            time.sleep(10)
            print(run(c, "docker logs aisoc-demo-tkg-sync-1 --since 30s 2>&1 | tail -30")[1])
        else:
            print("=== sync logs ok ===")
            print(logs)
    finally:
        c.close()

    # Auth + search newest alert titles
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
    tok = sw["access_token"]

    # pull newest titles via alerts API
    st, alerts = api("/api/v1/alerts?limit=8&sort=-created_at", tok)
    items = alerts.get("items") or alerts.get("alerts") or []
    print("alerts_api", st, "n=", len(items))
    for a in items[:8]:
        title = a.get("title") or ""
        q = title[:40]
        st2, body = api(f"/api/v1/tkg/entities?q={urllib.parse.quote(q)}&limit=5", tok)
        names = [e.get("name") for e in (body.get("entities") or [])]
        hit = any(title in (n or "") or (n or "") in title for n in names)
        print("title_search", "HIT" if hit else "MISS", title[:70], "->", names[:3])

    st3, overview = api("/api/v1/tkg/overview?limit=50", tok)
    print("overview", st3, "keys", list(overview.keys()) if isinstance(overview, dict) else type(overview), "nodes", len(overview.get("nodes") or overview.get("entities") or []) if isinstance(overview, dict) else None)


if __name__ == "__main__":
    main()
