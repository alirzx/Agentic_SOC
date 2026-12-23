"""Generate disposable, tenant-restricted development credentials outside Git."""

import base64
import hashlib
import json
import os
import secrets
import sys
from pathlib import Path

os.umask(0o077)
root = Path(sys.argv[1]).resolve()
if not root.is_relative_to(Path("/tmp")) or root.is_relative_to(Path.cwd()):
    raise SystemExit("use a fresh directory under /tmp outside the checkout")
root.mkdir(mode=0o700)
tenant = "11111111-1111-1111-1111-111111111111"
gateway = secrets.token_hex(32)
password = secrets.token_hex(32)
client = {
    "client_id": "acceptance",
    "key_sha256": hashlib.sha256(gateway.encode()).hexdigest(),
    "tenants": [tenant],
    "allow_tenantless": False,
    "allow_secret_decode": False,
}
(root / "gateway.env").write_text(
    "DLP_CLIENTS_JSON='" + json.dumps([client]) + "'\nDLP_MASTER_KEY_B64=" + base64.b64encode(os.urandom(32)).decode() + "\n"
)
(root / "db.env").write_text(f"POSTGRES_PASSWORD={password}\n")
(root / "soc.env").write_text(f"""DATABASE_URL=postgresql+asyncpg://soc:{password}@db:5432/soc
REDIS_URL=redis://redis:6379/0
AISOC_AGENTS_TENANT_SIGNING_KEY={secrets.token_hex(32)}
SECRET_KEY={secrets.token_hex(32)}
JWT_SECRET={secrets.token_hex(32)}
AISOC_LLM_PRIVACY_ENABLED=1
AISOC_PRIVACY_REMOTE_API_KEY={gateway}
AISOC_PRIVACY_REMOTE_URL=http://gateway:8484
AISOC_PRIVACY_BACKEND=remote
AISOC_ENV=test
ENVIRONMENT=test
""")
key = root / "engine"
key.write_text(secrets.token_hex(32))
# Private parent directory. Compose bind-mounts this file for the isolated UIDs.
key.chmod(0o444)
