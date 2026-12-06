"""Confirm backfilled deliveries are draining; inspect alert entity fields for graph nodes."""
from __future__ import annotations

import json
import time

import paramiko

HOST, USER, PASSWORD = "192.168.0.55", "api", "Tow3e@kmha%$#"
CAO = "5b47e6ac-2191-48cd-b5bc-3dba214d70f3"


def run(c, cmd, timeout=180):
    _, stdout, stderr = c.exec_command(cmd, timeout=timeout)
    out = stdout.read().decode("utf-8", errors="replace")
    err = stderr.read().decode("utf-8", errors="replace")
    return stdout.channel.recv_exit_status(), out, err


def main():
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(HOST, username=USER, password=PASSWORD, timeout=30)
    try:
        py = f"""
import asyncio, os, asyncpg, json
CAO='{CAO}'
async def main():
    url=os.environ['DATABASE_URL'].replace('postgresql+asyncpg://','postgresql://')
    conn=await asyncpg.connect(url)
    try:
        states=await conn.fetch('''
          SELECT state, count(*)::int n FROM tkg_alert_deliveries
           WHERE tenant_id=$1::uuid GROUP BY 1 ORDER BY 2 DESC
        ''', CAO)
        print('states', [dict(r) for r in states])
        due=await conn.fetchval('''
          SELECT count(*) FROM tkg_alert_deliveries
           WHERE tenant_id=$1::uuid AND state IN ('not_submitted','retry_scheduled')
             AND next_attempt<=now()
        ''', CAO)
        print('due_now', due)
        # sample newly enqueued
        rows=await conn.fetch('''
          SELECT id::text, state, error_code, attempts, created_at::text, updated_at::text
            FROM tkg_alert_deliveries
           WHERE tenant_id=$1::uuid AND created_at > now() - interval '10 minutes'
           ORDER BY created_at DESC LIMIT 8
        ''', CAO)
        print('recent_deliveries', [dict(r) for r in rows])
        # entity fields from newest bound alerts
        alerts=await conn.fetch('''
          SELECT a.title, a.llm_payload
            FROM alerts a JOIN tkg_alert_deliveries d ON d.alert_row_id=a.id
           WHERE a.tenant_id=$1::uuid AND d.state='bound'
           ORDER BY a.created_at DESC LIMIT 5
        ''', CAO)
        for a in alerts:
            p=a['llm_payload']
            if isinstance(p,str): p=json.loads(p)
            print('entity_fields', a['title'][:60], {{
              'entity': p.get('entity'),
              'entity_type': p.get('entity_type'),
              'risk_object': p.get('risk_object'),
              'risk_object_type': p.get('risk_object_type'),
              'host': (p.get('alert_fields') or {{}}).get('host') if isinstance(p.get('alert_fields'), dict) else None,
              'src': (p.get('alert_fields') or {{}}).get('src') if isinstance(p.get('alert_fields'), dict) else None,
            }})
    finally:
        await conn.close()
asyncio.run(main())
"""
        sftp = c.open_sftp()
        with sftp.file("/tmp/tkg_drain.py", "w") as f:
            f.write(py)
        sftp.close()

        for i in range(4):
            print(f"=== poll {i} ===")
            print(run(c, "docker exec aisoc-demo-api python /tmp/tkg_drain.py")[1] if i else "")
            if i == 0:
                print(run(c, "docker cp /tmp/tkg_drain.py aisoc-demo-api:/tmp/tkg_drain.py && docker exec aisoc-demo-api python /tmp/tkg_drain.py")[1])
            else:
                print(run(c, "docker exec aisoc-demo-api python /tmp/tkg_drain.py")[1])
            print(run(c, "docker logs aisoc-demo-tkg-sync-1 --since 45s 2>&1 | tail -25")[1])
            time.sleep(15)
    finally:
        c.close()


if __name__ == "__main__":
    main()
