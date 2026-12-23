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


def reply(req, text="ok"):
    from app.runtime.engine.v2 import Identity, Result

    return Result(
        **{k: getattr(req, k) for k in Identity.model_fields},
        state="completed",
        text=text,
        usage=Usage(attempts=1, input_tokens=10, output_tokens=2, tool_calls=0, auxiliary_calls=0),
    )


@pytest.mark.asyncio
async def test_protected_turn(privacy_enabled, monkeypatch):
    from app.llm import safe_ainvoke
    from app.llm.factory import make_chat_model
    from app.privacy.context import privacy_context
    from app.runtime.engine.dispatch import FIXTURE, ExecutionError, evaluation
    from langchain_core.messages import HumanMessage, SystemMessage

    seen = []
    host = "endpoint01.corp.synthetic.test"

    async def provider(req):
        seen.append(req)
        assert host not in req.model_dump_json()
        return reply(req, req.messages[-1].content)

    monkeypatch.setenv("AISOC_RUNTIME_ATTEMPTS", "1")
    with privacy_context(FIXTURE):
        async with evaluation(FIXTURE, FIXTURE, native=provider) as run:
            model = make_chat_model("summary", workload="summary", max_tokens=512)
            messages = [SystemMessage(content="Test"), HumanMessage(content="host=" + host)]
            response = await safe_ainvoke(model, messages)
            assert response.content == "host=" + host
            with pytest.raises(ExecutionError, match="budget"):
                await safe_ainvoke(model, messages)
            assert run.events[-1].usage.output_tokens == 2
        with pytest.raises(ExecutionError, match="expired"):
            await safe_ainvoke(model, messages)
    assert len(seen) == 1


@pytest.mark.parametrize(
    "name,value",
    [
        ("ROUTES", "{canary"),
        ("ROLES", '{"planner":"summary"}'),
        ("TIMEOUT_SECONDS", "nan"),
        ("HERMES_ENABLED", "true"),
        ("STREAMING", "1"),
        ("RETENTION_SECONDS", "1"),
        ("REASONING", "high"),
    ],
)
def test_startup_rejects_bad_config(monkeypatch, name, value):
    from app.runtime.engine.settings import startup_check

    monkeypatch.setenv("AISOC_RUNTIME_" + name, value)
    with pytest.raises(RuntimeError, match="invalid or unreadable") as error:
        startup_check()
    assert "canary" not in str(error.value)


@pytest.mark.asyncio
async def test_attempt_deadline_and_audit(monkeypatch, caplog):
    import json

    from app.runtime.engine.dispatch import FIXTURE, ExecutionError, evaluation

    caplog.set_level("INFO", "soc.execution")
    monkeypatch.setenv("AISOC_RUNTIME_TIMEOUT_SECONDS", "2")

    async def provider(req):
        assert req.timeout_ms == 2000
        raise ExecutionError("sensitive-canary")

    messages = [{"role": role, "content": "private-canary"} for role in ("system", "system", "user")]
    async with evaluation(FIXTURE, FIXTURE, native=provider) as run:
        with pytest.raises(ExecutionError):
            await run.execute(FIXTURE, "summary", messages, Options(max_tokens=32), timeout=10)
        assert run.uncertain
    records = [json.loads(r.getMessage()) for r in caplog.records if r.name == "soc.execution"]
    assert [r["status"] for r in records] == ["started", "unknown"]
    assert records[-1]["error"] == "unknown" and records[-1]["usage"] is None
    assert "canary" not in json.dumps(records)
