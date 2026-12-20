"""Fix tkg-sync connectivity, inspect enqueue gaps, probe graph search for a recent CAO entity."""
from __future__ import annotations

import json
import urllib.parse
import urllib.request

import paramiko

HOST, USER, PASSWORD = "192.168.0.55", "api", "Tow3e@kmha%$#"
CAO = "5b47e6ac-2191-48cd-b5bc-3dba214d70f3"
REPO = "/home/api/Agentic_SOC"


def run(c, cmd, timeout=180):
    _, stdout, stderr = c.exec_command(cmd, timeout=timeout)
    out = stdout.read().decode("utf-8", errors="replace")
    err = stderr.read().decode("utf-8", errors="replace")
    code = stdout.channel.recv_exit_status()
    return code, out, err


def main():
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(HOST, username=USER, password=PASSWORD, timeout=30)
    try:
        print("=== networks ===")
        print(run(c, "docker inspect aisoc-demo-tkg-sync-1 --format '{{json .NetworkSettings.Networks}}' | python3 -m json.tool | head -40")[1])
        print(run(c, "docker exec aisoc-demo-tkg-sync-1 getent hosts postgres || true; docker exec aisoc-demo-tkg-sync-1 printenv DATABASE_URL | sed 's/:[^:@]*@/:***@/'")[1])

        print("=== restart sync+reconcile ===")
        print(run(c, "docker restart aisoc-demo-tkg-sync-1 aisoc-demo-tkg-reconcile-1")[1])
        import time
        time.sleep(8)
        print(run(c, "docker logs aisoc-demo-tkg-sync-1 --tail 30 2>&1")[1])

        # Why 222 alerts lack deliveries: connector mismatch?
        py = f"""
import asyncio, os, asyncpg
CAO='{CAO}'
async def main():
    url=os.environ['DATABASE_URL'].replace('postgresql+asyncpg://','postgresql://')
    conn=await asyncpg.connect(url)
    try:
        rows=await conn.fetch('''
          SELECT a.connector_id::text AS alert_conn,
                 count(*)::int AS n,
                 count(*) FILTER (
                   WHERE NOT EXISTS (SELECT 1 FROM tkg_alert_deliveries d WHERE d.alert_row_id=a.id)
                 )::int AS missing
            FROM alerts a
           WHERE a.tenant_id=$1::uuid
           GROUP BY 1 ORDER BY 2 DESC
        ''', CAO)
        print('by_connector:')
        for r in rows: print(dict(r))
        binds=await conn.fetch('''
          SELECT id::text, connector_id::text, enabled, auto_ingest
            FROM workspace_tkg_bindings WHERE tenant_id=$1::uuid
        ''', CAO)
        print('bindings', [dict(r) for r in binds])

        # sample entity-ish fields from a bound recent alert payload
        row=await conn.fetchrow('''
          SELECT a.id::text, a.title, a.llm_payload
            FROM alerts a
            JOIN tkg_alert_deliveries d ON d.alert_row_id=a.id AND d.state='bound'
           WHERE a.tenant_id=$1::uuid
           ORDER BY a.created_at DESC LIMIT 1
        ''', CAO)
        payload=row['llm_payload'] if row else {{}}
        if isinstance(payload, str):
            import json as _j; payload=_j.loads(payload)
        keys=list(payload.keys())[:40] if isinstance(payload, dict) else []
        print('sample_alert', row['id'] if row else None, row['title'] if row else None)
        print('payload_keys', keys)
        for k in ('src_ip','dest_ip','host','hostname','user','src','dest','affected_hosts','entities'):
            if isinstance(payload, dict) and k in payload:
                print('field', k, str(payload[k])[:120])
        # affected_* columns
        cols=await conn.fetch('''
          SELECT column_name FROM information_schema.columns
           WHERE table_name='alerts' AND column_name LIKE 'affected%'
        ''')
        print('affected_cols', [r['column_name'] for r in cols])
        if row:
            aff=await conn.fetchrow('''
              SELECT affected_hosts, affected_users, affected_ips
                FROM alerts WHERE id=$1::uuid
            ''', row['id'])
            print('affected', dict(aff) if aff else None)
    finally:
        await conn.close()
asyncio.run(main())
"""
        sftp = c.open_sftp()
        with sftp.file("/tmp/tkg_diag3.py", "w") as f:
            f.write(py)
        sftp.close()
        print("=== connector gap ===")
        print(run(c, "docker cp /tmp/tkg_diag3.py aisoc-demo-api:/tmp/tkg_diag3.py && docker exec aisoc-demo-api python /tmp/tkg_diag3.py")[1])
    finally:
        c.close()

    # Probe graph entity search via API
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
    headers = {"Authorization": f"Bearer {tok}", "X-Tenant-Id": CAO}
    for q in ("192.168", "chrome", "ssh", "T1190", "bruteforce", "172.16"):
        req = urllib.request.Request(
            f"http://{HOST}:8888/api/v1/tkg/entities?q={urllib.parse.quote(q)}&limit=5",
            headers=headers,
        )
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                body = json.loads(r.read().decode())
                items = body.get("items") or body.get("entities") or body.get("results") or body
                n = len(items) if isinstance(items, list) else body
                print("search", q, r.status, "n=", n if isinstance(n, int) else type(n).__name__, str(items)[:200] if isinstance(items, list) and items else body)
        except Exception as e:
            body = ""
            if hasattr(e, "read"):
                try:
                    body = e.read().decode()[:300]
                except Exception:
                    pass
            print("search", q, getattr(e, "code", e), body)


if __name__ == "__main__":
    main()
