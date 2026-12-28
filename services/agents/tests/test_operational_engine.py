from uuid import uuid4
from unittest.mock import AsyncMock
import json

import httpx
import pytest

from app.runtime.engine import operational as op
from app.runtime.engine.dispatch import ExecutionError


@pytest.fixture
def workspace(monkeypatch, tmp_path):
    tenant = str(uuid4())
    monkeypatch.setenv("AISOC_LLM_PRIVACY_REQUIRED", "1")
    key = tmp_path / "key"
    key.write_text(uuid4().hex)
    for k, v in dict(
        OPERATIONAL="true",
        WORKSPACES=json.dumps([tenant]),
        KEY_FILE=str(key),
        ROUTES='{"auto":"hermes","summary":"hermes"}',
        HERMES_ENABLED="true",
    ).items():
        monkeypatch.setenv("AISOC_RUNTIME_" + k, v)
    return tenant


def test_scope(workspace, monkeypatch):
    assert op.selected("auto", str(uuid4()), True) is None
    assert op.selected("report", workspace, True) is None
    with pytest.raises(ExecutionError):
        op.selected("auto", workspace, False)
    monkeypatch.setenv("AISOC_RUNTIME_LOCAL_MODEL", "qwen3:1.7b")
    with pytest.raises(ValueError):
        op.selected("auto", workspace, True)


@pytest.mark.asyncio
@pytest.mark.parametrize("profile,fault",
    [(name,None) for name in op.PROFILES] + [("summary",fault) for fault in ("fixture","usage","mismatch")])
async def test_protected_provider(workspace, monkeypatch, profile, fault):
    monkeypatch.setenv("AISOC_RUNTIME_ROUTES", json.dumps({profile:"hermes"}))
    from app.llm import contract
    from app.privacy.gateway import PRIVACY_SYSTEM_GUIDANCE
    from types import SimpleNamespace

    original = httpx.AsyncClient
    body = dict(
        model="tenant-alias",
        max_tokens=320,
        messages=[
            dict(role="system", content=PRIVACY_SYSTEM_GUIDANCE),
            dict(role="system", content="summary"),
            dict(role="user", content="HOST_projected"),
        ],
    )
    gateway = SimpleNamespace(
        is_remote=True,
        tenant_id=workspace,
        encode_http_body=AsyncMock(return_value=body),
        decode_response=AsyncMock(return_value={"restored": True}),
    )
    monkeypatch.setattr(contract, "current_privacy_gateway", lambda: gateway)
    calls = []

    class Stream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield (str(turn.attempt_id) + "\n").encode()
            yield result.model_dump_json().encode()

    turn = result = None

    def respond(req):
        nonlocal turn, result
        assert b"raw.example" not in req.content
        if req.url.host == "provider.invalid":
            assert req.headers["Authorization"] == "Bearer dummy"
            assert json.loads(req.content) == body
            calls.append(1)
            return httpx.Response(
                200,
                json=dict(
                    choices=[dict(message=dict(role="assistant", content="ok"), finish_reason="stop")],
                    usage={} if fault == "usage" else dict(prompt_tokens=15, completion_tokens=2, total_tokens=17, prompt_tokens_details={"cached_tokens": 3}, completion_tokens_details={"reasoning_tokens": 1}),
                ),
            )
        assert "dummy" not in str(req.headers) and b"tenant-alias" not in req.content
        if req.method == "GET":
            return httpx.Response(
                200,
                json=dict(
                    auth=dict(type="bearer", required=True),
                    soc_v2=dict(version=op.VERSION, profiles=sorted(op.PROFILES), provider="fixture" if fault == "fixture" else "soc"),
                ),
            )
        if req.url.path.endswith("/execute"):
            turn = op.Attempt.model_validate_json(req.content)
            assert turn.profile == profile and turn.role == op.PROFILES[profile].role
            return httpx.Response(200, stream=Stream())
        result = op.Result.model_validate_json(req.content)
        assert (result.usage.cached_tokens, result.usage.reasoning_tokens) == (3, 1)
        if fault == "mismatch":
            result = result.model_copy(update={"attempt_id": uuid4()})
        return httpx.Response(204)

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(respond), **kw))
    call = contract.safe_chat_completions_request(
        workload=profile,
        messages=[dict(role="user", content="raw.example")],
        model="tenant-alias",
        url="https://provider.invalid/chat",
        max_tokens=320,
        api_key="dummy",
    )
    if fault:
        with pytest.raises(ExecutionError):
            await call
        gateway.decode_response.assert_not_awaited()
    else:
        assert await call == {"restored": True}
    assert len(calls) == int(fault != "fixture")


@pytest.mark.asyncio
@pytest.mark.parametrize("profile", [name for name in op.PROFILES if not name.startswith("api")])
async def test_auto_binding(workspace, monkeypatch, profile):
    monkeypatch.setenv("AISOC_RUNTIME_ROUTES", json.dumps({profile:"hermes"}))
    from types import SimpleNamespace
    from langchain_core.messages import AIMessage
    from app.llm import contract, factory
    from app.privacy import context
    from app.privacy.gateway import PRIVACY_SYSTEM_GUIDANCE

    gateway = SimpleNamespace(
        is_remote=True,
        tenant_id=workspace,
        cache_namespace="test",
        encode_messages=AsyncMock(
            return_value=[
                dict(role="system", content=PRIVACY_SYSTEM_GUIDANCE),
                dict(role="system", content="triage"),
                dict(role="user", content="protected"),
            ]
        ),
        decode_response=AsyncMock(return_value="restored"),
    )
    monkeypatch.setattr(context, "current_privacy_gateway", lambda: gateway)
    monkeypatch.setattr(contract, "current_privacy_gateway", lambda: gateway)
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic")
    model = factory.make_chat_model(op.PROFILES[profile].role, workload=profile, max_tokens=512)
    assert model.max_retries == 0
    response = AIMessage(content="protected")

    async def check(config, invoked_profile, body, guidance, invoke):
        assert body["model"] == model.model_name and body["max_tokens"] == 512 and invoked_profile == profile
        assert body["messages"][-1]["content"] == "protected"
        return await invoke()

    monkeypatch.setattr(op, "execute", check)
    monkeypatch.setattr(type(model), "ainvoke", AsyncMock(return_value=response))
    assert await contract.safe_ainvoke(model, [dict(role="user", content="synthetic")]) == "restored"
    gateway.tenant_id = str(uuid4())
    with pytest.raises(ExecutionError):
        await contract.safe_ainvoke(model, [dict(role="user", content="synthetic")])
