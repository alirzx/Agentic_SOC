from uuid import uuid4

import pytest
from app.runtime.engine.settings import RuntimeSettings
from app.runtime.engine.v2 import PROFILES, VERSION, Attempt, Message, Options, Usage


@pytest.mark.parametrize("profile", PROFILES)
def test_profiles(profile):
    policy = PROFILES[profile]
    args = {
        "version": VERSION,
        "run_id": uuid4(),
        "turn_id": uuid4(),
        "attempt_id": uuid4(),
        "profile": profile,
        "role": policy.role,
        "messages": (
            Message(role="system", content="privacy"),
            Message(role="system", content="SOC"),
            Message(role="user", content="test"),
        ),
        "timeout_ms": 1000,
    }
    turn = Attempt(**args, options=Options(max_tokens=policy.output))
    assert turn == Attempt.model_validate_json(turn.model_dump_json())
    with pytest.raises(ValueError):
        Attempt(**args, options=Options(max_tokens=policy.output + 1))
    with pytest.raises(ValueError):
        Attempt(**args, options=turn.options, endpoint="denied")


def test_policy(monkeypatch, tmp_path):
    assert RuntimeSettings().backend == "native"
    monkeypatch.setenv("AISOC_RUNTIME_ROUTES", '{"planner":"hermes"}')
    with pytest.raises(ValueError):
        RuntimeSettings()
    config = {"hermes_enabled": True, "key_file": tmp_path / "key"}
    settings = RuntimeSettings(**config)
    assert settings.select("assessment") == "native" and settings.select("planner") == "hermes"
    for extra in (
        {"roles": {"auto": "report"}},
        {"memory": True},
        {"compression": True},
        {"streaming": True},
        {"url": "https://external.invalid"},
        {"attempts": 22},
    ):
        with pytest.raises(ValueError):
            RuntimeSettings(**config, **extra)
    assert Usage().attempts is None and Usage().cached_tokens is None
