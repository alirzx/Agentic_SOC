"""One-worker acceptance probe. Run on stdin inside the disposable Engine."""

import concurrent.futures
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from uuid import uuid4

from soc_engine.v2 import VERSION, Result

assert os.geteuid() == 10001 and os.statvfs("/").f_flag & os.ST_RDONLY
secret = Path(os.environ["SOC_ENGINE_KEY_FILE"]).read_text().strip()
cgroup = Path("/sys/fs/cgroup")


def cpu():
    return int((cgroup / "cpu.stat").read_text().split()[1])


def attempt(ms=30000):
    return {
        "version": VERSION,
        "profile": "summary",
        "role": "summary",
        "run_id": str(uuid4()),
        "turn_id": str(uuid4()),
        "attempt_id": str(uuid4()),
        "timeout_ms": ms,
        "options": {"max_tokens": 64},
        "messages": [
            {"role": role, "content": text}
            for role, text in [("system", "Privacy"), ("system", "SOC"), ("user", "A03 log canary never publish")]
        ],
    }


def post(data, authorized=True):
    headers = {"Content-Type": "application/json"}
    if authorized:
        headers["Authorization"] = "Bearer " + secret
    req = urllib.request.Request("http://127.0.0.1:8097/v1/soc/execute", data=json.dumps(data).encode(), headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=40) as r:
            result = Result.model_validate_json(r.read())
            assert result.text == "Synthetic summary" and str(result.attempt_id) == data["attempt_id"], result.error
            return r.status
    except urllib.error.HTTPError as error:
        return error.code


assert post({}, False) == 401 and post({}) == 400
start = cpu()
t = time.monotonic()
sample = attempt()
workers = memory = processes = 0
overload = None
with concurrent.futures.ThreadPoolExecutor(1) as pool:
    task = pool.submit(post, sample)
    while not task.done():
        commands = []
        for path in Path("/proc").glob("[0-9]*/cmdline"):
            try:
                commands.append(path.read_bytes())
            except ProcessLookupError:
                continue
            except FileNotFoundError:
                continue
        workers = max(workers, sum(b"soc_engine.offline" in cmd for cmd in commands))
        processes = max(processes, len(commands))
        memory = max(memory, int((cgroup / "memory.current").read_text()))
        if workers and overload is None:
            overload = post(attempt())
        time.sleep(0.04)
    status = task.result()
elapsed = time.monotonic() - t
print(
    json.dumps(
        {
            "elapsed_s": round(elapsed, 3),
            "cpu_percent": round((cpu() - start) / 10000 / elapsed, 2),
            "sampled_peak_bytes": memory,
            "workers": workers,
            "processes": processes,
            "status": status,
            "overload": overload,
        }
    )
)
assert status == 200 and overload == 429 and workers == 1
assert post(sample) == 409
t = time.monotonic()
assert post(attempt(60)) == 504
print("timeout_ms", round(1000 * (time.monotonic() - t)))
