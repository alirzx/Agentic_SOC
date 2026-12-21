"""Client output alone cannot establish an engine-backed provider call."""

import json
from uuid import uuid4

import pytest

from scripts.hermes_acceptance.receipts import receipts


@pytest.mark.parametrize("change", ["ok", "usage", "model", "missing", "duplicate"])
def test_model_receipts(tmp_path, change):
    run, attempt, turn = (str(uuid4()) for _ in range(3))
    base = dict(backend="hermes", run_id=run, attempt_id=attempt, turn_id=turn, profile="registry", model="qwen3:1.7b")
    usage = dict(input_tokens=31, output_tokens=20, attempts=1, tool_calls=0, auxiliary_calls=0)
    done = dict(timestamp="test", **base, status="completed", usage=usage)
    client = [
        dict(timestamp="test", **base, status="started"),
        done,
        dict(case="triage", run_id=run, events=[["registry", "completed", attempt]]),
    ]
    engine = [dict(timestamp="test", **base, status=s) for s in ("admitted", "provider_started", "provider_completed")]
    engine.append(done.copy())
    if change == "usage":
        engine[-1]["usage"] = dict(usage, output_tokens=19)
    elif change == "model":
        engine[2]["model"] = "other"
    elif change == "missing":
        engine.pop(2)
    elif change == "duplicate":
        engine.insert(1, engine[1])
    paths = tmp_path / "client", tmp_path / "engine"
    for path, events in zip(paths, (client, engine), strict=True):
        path.write_text("".join(json.dumps(event) + "\n" for event in events))
    if change == "ok":
        assert list(receipts(*paths)) == [(run, "registry", "completed", 31, 20)]
    else:
        with pytest.raises(ValueError):
            list(receipts(*paths))
