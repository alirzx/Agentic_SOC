"""Correlate local model transport receipts. Domain and persistence gates are separate."""

import json
import sys
from pathlib import Path
from uuid import UUID


def records(path):
    with Path(path).open(encoding="utf-8") as source:
        for line in source:
            if line.startswith(('{"timestamp":', '{"case":')):
                yield json.loads(line)


def check(condition):
    if not condition:
        raise ValueError("missing or inconsistent local inference receipt")


def receipts(client, server):
    model = "qwen3:1.7b"
    engine = list(records(server))
    rows = list(records(client))
    cases = [r for r in rows if "case" in r]
    check(cases)
    seen = set()
    for case in cases:
        run = str(UUID(case["run_id"]))
        for profile, state, attempt in case["events"]:
            check(attempt not in seen)
            seen.add(attempt)
            key = (run, str(UUID(attempt)), profile)

            def events(source):
                return [e for e in source if (e.get("run_id"), e.get("attempt_id"), e.get("profile")) == key]

            soc, peer = events(rows), events(engine)
            check([e["status"] for e in soc] == ["started", state])
            check(all(e["model"] == model and e["backend"] == "hermes" for e in soc))
            if state != "completed":
                yield (run, profile, state, None, None)
                continue
            check([e["status"] for e in peer] == ["admitted", "provider_started", "provider_completed", "completed"])
            check(all(e["turn_id"] == soc[0]["turn_id"] for e in soc + peer))
            check(peer[1]["model"] == peer[2]["model"] == model)
            usage = soc[-1]["usage"]
            check(usage == peer[-1]["usage"] and usage["attempts"] == 1)
            check(usage["tool_calls"] == usage["auxiliary_calls"] == 0)
            check(0 < usage["output_tokens"] <= 2048 and 0 < usage["input_tokens"] <= 12288 - usage["output_tokens"])
            yield (run, profile, state, usage["input_tokens"], usage["output_tokens"])
    check(all(e["attempt_id"] in seen for e in engine if e.get("status") == "provider_started"))
    check(all(e["attempt_id"] in seen for e in rows if e.get("status") == "started" and e.get("backend") == "hermes"))


if __name__ == "__main__":
    verified = list(receipts(*sys.argv[1:]))
    for row in verified:
        print(*row)
    native = {"threat-intel", "correlation", "decision", "validation", "report", "response"}
    absent = any("case" in row and row["case"] not in native and not row["events"] for row in records(sys.argv[1]))
    if absent or not verified or any(row[2] != "completed" for row in verified):
        raise SystemExit("incomplete inference coverage")
