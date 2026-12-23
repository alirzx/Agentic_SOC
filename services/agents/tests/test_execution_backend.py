from unittest.mock import AsyncMock, Mock

import pytest
from app.runtime.engine.backend import NativeRuntimeBackend, RuntimeError, selected_backend
from app.runtime.engine.contract import ExecutionMode, ExecutionRequest, Message, ModelOptions
from langchain_core.messages import AIMessage
from pydantic import ValidationError


def request(profile="soc-single-pass", **kwargs):
    return ExecutionRequest(
        agent="summary",
        agent_version="1",
        profile=profile,
        mode=ExecutionMode.SINGLE,
        role="summary",
        messages=(Message(role="system", content="Summarize"), Message(role="user", content="Synthetic fixture")),
        **kwargs,
    )


def test_contract(monkeypatch):
    monkeypatch.delenv("AISOC_EVAL_BACKEND", raising=False)
    assert selected_backend() == "native"
    monkeypatch.setenv("AISOC_EVAL_BACKEND", "hermes")
    monkeypatch.setenv("AISOC_ENV", "production")
    with pytest.raises(RuntimeError):
        selected_backend()
    for options in ({"temperature": 1}, {"max_tokens": 0}, {"response_format": "json"}):
        with pytest.raises(ValidationError):
            ModelOptions(**options)
    with pytest.raises(ValidationError):
        request("soc-structured")
    with pytest.raises(ValidationError):
        request(api_key="forbidden")
    request_value = request()
    assert ExecutionRequest.model_validate_json(request_value.model_dump_json()) == request_value


@pytest.mark.asyncio
async def test_native():
    model = Mock(model_name="native-test", model="native-test", ainvoke=AsyncMock(return_value=AIMessage(content="ok")))
    factory, admit = Mock(return_value=model), Mock()
    result = await NativeRuntimeBackend(factory=factory, admit_provider_call=admit).execute(request())
    factory.assert_called_once_with("summary", temperature=0.0, max_tokens=768)
    admit.assert_called_once()
    assert result.text == "ok"


@pytest.mark.asyncio
@pytest.mark.parametrize("text", ["broken", '{"classification":"test"}', '{"classification":"test","confidence":2}'])
async def test_invalid_structured(monkeypatch, privacy_enabled, text):
    from app.runtime.evaluation.engine import evaluate_fixture

    monkeypatch.setenv("AISOC_EVAL_BACKEND", "native")
    model = Mock(
        model="native-test",
        model_name="native-test",
        ainvoke=AsyncMock(side_effect=[AIMessage(content="summary"), AIMessage(content=text)]),
    )
    with pytest.raises(ValueError):
        await evaluate_fixture(native_fixture_factory=Mock(return_value=model))
    assert model.ainvoke.await_count == 2
