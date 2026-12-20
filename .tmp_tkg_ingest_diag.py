"""Diagnose why CAO alerts are not landing in Graph Explorer / TKG."""
from __future__ import annotations

import json
import urllib.request

import paramiko

HOST, USER, PASSWORD = "192.168.0.55", "api", "Tow3e@kmha%$#"
CAO = "5b47e6ac-2191-48cd-b5bc-3dba214d70f3"
DEMO = "00000000-0000-0000-0000-000000000001"


def run(c: paramiko.SSHClient, cmd: str, timeout: int = 90) -> str:
    _, stdout, stderr = c.exec_command(cmd, timeout=timeout)
    out = stdout.read().decode("utf-8", errors="replace")
    err = stderr.read().decode("utf-8", errors="replace")
    if err.strip():
        return out + "\nERR:\n" + err[-1500:]
    return out


def main() -> None:
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(HOST, username=USER, password=PASSWORD, timeout=30)
    try:
        print("=== containers ===")
        print(run(c, "docker ps --format '{{.Names}} {{.Status}}' | grep -Ei 'tkg|api|correl|ingest|fusion'"))

        print("=== api TKG env ===")
        print(
            run(
                c,
                "docker inspect aisoc-demo-api --format '{{json .Config.Env}}' | "
                "python3 -c \"import sys,json; e=json.load(sys.stdin); "
                "print('\\n'.join(sorted(x for x in e if 'TKG' in x)))\"",
            )
        )

        print("=== tkg-sync env (flags only) ===")
        print(
            run(
                c,
                "docker inspect aisoc-demo-tkg-sync-1 --format '{{json .Config.Env}}' 2>/dev/null | "
                "python3 -c \"import sys,json; e=json.load(sys.stdin); "
                "print('\\n'.join(sorted(x for x in e if any(k in x for k in "
                "('AUTO_INGEST','WORKER','DERIVED','ENABLED','ORIGIN')))))\"",
            )
        )

        print("=== tkg-reconcile env ===")
        print(
            run(
                c,
                "docker inspect aisoc-demo-tkg-reconcile-1 --format '{{json .Config.Env}}' 2>/dev/null | "
                "python3 -c \"import sys,json; e=json.load(sys.stdin); "
                "print('\\n'.join(sorted(x for x in e if any(k in x for k in "
                "('RECONCILE','DERIVED','ENABLED','ORIGIN')))))\"",
            )
        )

        py = f"""
import asyncio, os, asyncpg, json
from datetime import datetime, timezone, timedelta

CAO = '{CAO}'
DEMO = '{DEMO}'

async def main():
    url = os.environ['DATABASE_URL'].replace('postgresql+asyncpg://','postgresql://')
    conn = await asyncpg.connect(url)
    try:
        rows = await conn.fetch('''
          SELECT id::text, tenant_id::text, enabled, auto_ingest, derived_knowledge,
                 source_system, source_instance, kb_id::text
            FROM workspace_tkg_bindings
           ORDER BY tenant_id
        ''')
        print('bindings:')
        for r in rows:
            print(dict(r))

        for tid, label in ((CAO,'CAO'), (DEMO,'DEMO')):
            n_alerts = await conn.fetchval(
                "SELECT count(*) FROM alerts WHERE tenant_id=$1::uuid", tid)
            recent = await conn.fetchval(
                "SELECT count(*) FROM alerts WHERE tenant_id=$1::uuid AND created_at > now() - interval '7 days'", tid)
            print(f'alerts_{{label}}', n_alerts, 'last7d', recent)

        # delivery outbox
        for table in ('tkg_alert_deliveries', 'tkg_knowledge_deliveries'):
            exists = await conn.fetchval(
                "SELECT to_regclass($1) IS NOT NULL", table)
            if not exists:
                print(table, 'MISSING')
                continue
            rows = await conn.fetch(f'''
              SELECT state, count(*)::int AS n,
                     max(created_at) AS newest,
                     max(now() - created_at) FILTER (WHERE state NOT IN ('bound','quarantined')) AS oldest_pending
                FROM {{table}}
               GROUP BY 1 ORDER BY 2 DESC
            ''')
            print(table, 'by_state:')
            for r in rows:
                print(' ', dict(r))
            # per-tenant if column exists
            cols = await conn.fetch(
                "SELECT column_name FROM information_schema.columns WHERE table_name=$1", table)
            colnames = {{r['column_name'] for r in cols}}
            if 'tenant_id' in colnames:
                rows = await conn.fetch(f'''
                  SELECT tenant_id::text AS tid, state, count(*)::int AS n
                    FROM {{table}}
                   WHERE tenant_id = ANY($1::uuid[])
                   GROUP BY 1,2 ORDER BY 1,3 DESC
                ''', [CAO, DEMO])
                print(table, 'by_tenant_state:')
                for r in rows:
                    print(' ', dict(r))
            # recent errors
            if 'error_code' in colnames or 'last_error' in colnames:
                err_col = 'error_code' if 'error_code' in colnames else 'last_error'
                rows = await conn.fetch(f'''
                  SELECT {{err_col}} AS err, count(*)::int AS n
                    FROM {{table}}
                   WHERE state NOT IN ('bound')
                   GROUP BY 1 ORDER BY 2 DESC LIMIT 15
                ''')
                print(table, 'errors:')
                for r in rows:
                    print(' ', dict(r))

        # sample recent CAO alerts
        samples = await conn.fetch('''
          SELECT id::text, title, severity, created_at, case_id::text
            FROM alerts
           WHERE tenant_id=$1::uuid
           ORDER BY created_at DESC NULLS LAST
           LIMIT 8
        ''', CAO)
        print('recent_cao_alerts:')
        for r in samples:
            print(' ', dict(r))
    finally:
        await conn.close()

asyncio.run(main())
"""
        # write script via sftp to avoid quoting hell
        sftp = c.open_sftp()
        with sftp.file("/tmp/tkg_diag.py", "w") as f:
            f.write(py)
        sftp.close()
        print("=== db diagnosis ===")
        print(
            run(
                c,
                "docker cp /tmp/tkg_diag.py aisoc-demo-api:/tmp/tkg_diag.py && "
                "docker exec aisoc-demo-api python /tmp/tkg_diag.py",
                timeout=120,
            )
        )

        print("=== tkg-sync recent logs ===")
        print(run(c, "docker logs aisoc-demo-tkg-sync-1 --since 6h 2>&1 | tail -60"))
        print("=== tkg-reconcile recent logs ===")
        print(run(c, "docker logs aisoc-demo-tkg-reconcile-1 --since 6h 2>&1 | tail -40"))
    finally:
        c.close()


if __name__ == "__main__":
    main()
