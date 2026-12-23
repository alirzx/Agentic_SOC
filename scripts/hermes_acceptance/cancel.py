"""Close a fixture connection with an active worker and require prompt cleanup."""

import http.client
import json
import os
import time
from pathlib import Path
from uuid import uuid4

from soc_engine.v2 import VERSION


def active():
    for path in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            if b"soc_engine.offline" in path.read_bytes():
                return True
        except (ProcessLookupError, FileNotFoundError):
            continue
    return False


assert not active()
client = http.client.HTTPConnection("127.0.0.1", 8097, timeout=5)
payload = {
    "version": VERSION,
    "profile": "summary",
    "role": "summary",
    "run_id": str(uuid4()),
    "turn_id": str(uuid4()),
    "attempt_id": str(uuid4()),
    "timeout_ms": 30000,
    "options": {"max_tokens": 64},
    "messages": [{"role": role, "content": "Fixture cancellation"} for role in ("system", "system", "user")],
}
key = Path(os.environ["SOC_ENGINE_KEY_FILE"]).read_text().strip()
client.request("POST", "/v1/soc/execute", json.dumps(payload), {"Authorization": "Bearer " + key, "Content-Type": "application/json"})
for _ in range(100):
    if active():
        break
    time.sleep(0.02)
assert active()
client.close()
for _ in range(100):
    if not active():
        break
    time.sleep(0.02)
assert not active()
print("PASS disconnected worker reaped")
