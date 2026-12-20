"""Final CAO TKG delivery status after backfill + sync heal."""
from __future__ import annotations

import paramiko

HOST, USER, PASSWORD = "192.168.0.55", "api", "Tow3e@kmha%$#"
CAO = "5b47e6ac-2191-48cd-b5bc-3dba214d70f3"
SCRIPT = f"""
import asyncio, os, asyncpg, json
CAO='{CAO}'
async def main():
    url=os.environ['DATABASE_URL'].replace('postgresql+asyncpg://','postgresql://')
    conn=await asyncpg.connect(url)
    try:
        rows=await conn.fetch('''
          SELECT state, count(*)::int n FROM tkg_alert_deliveries
           WHERE tenant_id=$1::uuid GROUP BY 1 ORDER BY 2 DESC
        ''', CAO)
        missing=await conn.fetchval('''
          SELECT count(*) FROM alerts a WHERE a.tenant_id=$1::uuid
            AND NOT EXISTS (SELECT 1 FROM tkg_alert_deliveries d WHERE d.alert_row_id=a.id)
        ''', CAO)
        q=await conn.fetch('''
          SELECT error_code, count(*)::int n FROM tkg_alert_deliveries
           WHERE tenant_id=$1::uuid AND state='quarantined'
           GROUP BY 1 ORDER BY 2 DESC LIMIT 8
        ''', CAO)
        print(json.dumps({{'states':[dict(r) for r in rows],'missing':missing,'quarantine':[dict(r) for r in q]}}, indent=2))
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
        with sftp.file("/tmp/tkg_final.py", "w") as f:
            f.write(SCRIPT)
        sftp.close()
        _, stdout, stderr = c.exec_command(
            "docker cp /tmp/tkg_final.py aisoc-demo-api:/tmp/tkg_final.py && docker exec aisoc-demo-api python /tmp/tkg_final.py",
            timeout=60,
        )
        print(stdout.read().decode())
        err = stderr.read().decode()
        if err:
            print("ERR", err[:400])
        _, o, _ = c.exec_command(
            "docker inspect aisoc-demo-tkg-sync-1 --format '{{.State.Status}} restarts={{.RestartCount}}'; "
            "docker inspect aisoc-demo-tkg-reconcile-1 --format '{{.State.Status}} restarts={{.RestartCount}}'",
            timeout=30,
        )
        print(o.read().decode())
    finally:
        c.close()


if __name__ == "__main__":
    main()
