"""Compare vendored modules for separate service build contexts."""

import argparse
from pathlib import Path

root = Path(__file__).resolve().parents[1]
src = root / "services/agents/app/runtime/engine"
api = root / "services/api/app/_vendor/engine"
parser = argparse.ArgumentParser()
parser.add_argument("--hermes", type=Path)
parser.add_argument("--sync-api", action="store_true")
args = parser.parse_args()
for name in ("v2.py", "settings.py", "dispatch.py", "audit.py", "operational.py"):
    if args.sync_api:
        api.mkdir(exist_ok=True)
        (api / name).write_bytes((src / name).read_bytes())
    if (api / name).read_bytes() != (src / name).read_bytes():
        raise SystemExit(f"API drift in {name}")
if args.hermes:
    for name in ("contract.py", "v2.py", "audit.py"):
        if (args.hermes / "soc_engine" / name).read_bytes() != (src / name).read_bytes():
            raise SystemExit(f"Hermes drift in {name}")
