"""Deeper TKG outbox: missing deliveries, quarantine samples, worker health."""
from __future__ import annotations

import paramiko

HOST, USER, PASSWORD = "192.168.0.55", "api", "Tow3e@kmha%$#"
CAO = "5b47e6ac-2191-48cd-b5bc-3dba214d70f3"


def run(c, cmd, timeout=120):
    _, stdout, stderr = c.exec_command(cmd, timeout=timeout)
    return stdout.read().decode("utf-8", errors="replace") + (
        ("\nERR:\n" + stderr.read().decode()[-1000:]) if False else ""
    )


PY = f"""
import asyncio, os, asyncpg
CAO='{CAO}'
async def main():
    url=os.environ['DATABASE_URL'].replace('postgresql+asyncpg://','postgresql://')
    conn=await asyncpg.connect(url)
    try:
        cols=await conn.fetch(\"\"\"SELECT column_name FROM information_schema.columns
            WHERE table_name='tkg_alert_deliveries' ORDER BY ordinal_position\"\"\")
        print('delivery_cols', [r['column_name'] for r in cols])

        missing=await conn.fetchval('''
          SELECT count(*) FROM alerts a
           WHERE a.tenant_id=$1::uuid
             AND NOT EXISTS (
               SELECT 1 FROM tkg_alert_deliveries d WHERE d.alert_row_id=a.id
             )
        ''', CAO)
        print('cao_alerts_without_delivery', missing)

        missing_recent=await conn.fetchval('''
          SELECT count(*) FROM alerts a
           WHERE a.tenant_id=$1::uuid
             AND a.created_at > now() - interval '24 hours'
             AND NOT EXISTS (
               SELECT 1 FROM tkg_alert_deliveries d WHERE d.alert_row_id=a.id
             )
        ''', CAO)
        print('cao_alerts_24h_without_delivery', missing_recent)

        recent_with=await conn.fetch('''
          SELECT a.id::text, a.title, a.created_at, d.state, d.error_code, d.receipt_status,
                 d.updated_at
            FROM alerts a
            LEFT JOIN tkg_alert_deliveries d ON d.alert_row_id=a.id
           WHERE a.tenant_id=$1::uuid
           ORDER BY a.created_at DESC
           LIMIT 12
        ''', CAO)
        print('recent_join:')
        for r in recent_with:
            print(dict(r))

        q=await conn.fetch('''
          SELECT error_code, left(coalesce(error_detail,''),160) AS detail, count(*)::int AS n
            FROM tkg_alert_deliveries
           WHERE tenant_id=$1::uuid AND state='quarantined'
           GROUP BY 1,2 ORDER BY 3 DESC LIMIT 10
        ''', CAO)
        print('quarantine_samples:')
        for r in q:
            print(dict(r))

        pending=await conn.fetch('''
          SELECT state, count(*)::int AS n FROM tkg_alert_deliveries
           WHERE tenant_id=$1::uuid
             AND state NOT IN ('bound','quarantined')
           GROUP BY 1
        ''', CAO)
        print('nonterminal', [dict(r) for r in pending])

        # How are deliveries created? check max created vs alert created lag
        lag=await conn.fetchrow('''
          SELECT
            count(*) FILTER (WHERE d.state='bound') AS bound,
            count(*) FILTER (WHERE d.created_at > now() - interval '1 hour') AS deliveries_1h,
            count(*) FILTER (WHERE a.created_at > now() - interval '1 hour') AS alerts_1h
          FROM alerts a
          LEFT JOIN tkg_alert_deliveries d ON d.alert_row_id=a.id
          WHERE a.tenant_id=$1::uuid
        ''', CAO)
        print('lag', dict(lag))
    finally:
        await conn.close()
asyncio.run(main())
"""


def main():
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(HOST, username=USER, password=PASSWORD, timeout=30)
    try:
        sftp = c.open_sftp()
        with sftp.file("/tmp/tkg_diag2.py", "w") as f:
            f.write(PY)
        sftp.close()
        print(run(c, "docker cp /tmp/tkg_diag2.py aisoc-demo-api:/tmp/tkg_diag2.py && docker exec aisoc-demo-api python /tmp/tkg_diag2.py"))
        print("=== sync logs now ===")
        print(run(c, "docker logs aisoc-demo-tkg-sync-1 --tail 40 2>&1"))
        print("=== sync status ===")
        print(run(c, "docker inspect aisoc-demo-tkg-sync-1 --format '{{.State.Status}} {{.State.Running}} {{.State.ExitCode}} {{.RestartCount}}'"))
    finally:
        c.close()


if __name__ == "__main__":
    main()
