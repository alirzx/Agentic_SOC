import asyncio
import json
import os
import secrets
from pathlib import Path

import httpx
import pytest
from app.privacy.context import privacy_context
from app.runtime.engine.backend import RuntimeError
from app.runtime.engine.contract import PROFILES, ExecutionBudget, ExecutionRequest, Message
from app.runtime.engine.hermes import FIXTURE_TENANT, HermesRuntimeBackend

URL = "http://127.0.0.1:8097"
HOST = "endpoint01.corp.synthetic.test"


def fixture(profile="soc-single-pass", timeout=30000):
    policy = PROFILES[profile]
    return ExecutionRequest(
        agent=policy.role,
        agent_version="1",
        mode=policy.mode,
        role=policy.role,
        profile=profile,
        budget=ExecutionBudget(timeout_ms=timeout),
        messages=(Message(role="system", content="Summarize"), Message(role="user", content=f"host={HOST}")),
    )


@pytest.fixture
def backend(tmp_path, monkeypatch, privacy_enabled):
    monkeypatch.setenv("AISOC_EVAL_BACKEND", "hermes")
    key = tmp_path / "key"
    key.write_text(secrets.token_hex(24))
    return lambda fn: HermesRuntimeBackend(URL, key, transport=httpx.MockTransport(fn))


def caps():
    return httpx.Response(
        200,
        json={
            "auth": {"type": "bearer", "required": True},
            "soc": {"version": "soc.execution.v1", "profiles": sorted(PROFILES), "synthetic": True},
        },
    )


@pytest.mark.asyncio
async def test_projection(backend):
    seen = []

    def handler(req):
        if req.method == "GET":
            return caps()
        assert HOST not in req.content.decode()
        data = json.loads(req.content)
        assert [m["role"] for m in data["messages"]] == ["system", "system", "user"]
        text = data["messages"][-1]["content"]
        assert "HOST_" in text
        seen.append(data["run_id"])
        return httpx.Response(
            200,
            json={
                **{k: data[k] for k in ("version", "run_id", "correlation_id")},
                "state": "completed",
                "text": text,
                "usage": {"attempts": 1, "input_tokens": 2, "output_tokens": 3},
                "model": "fixture-summary",
            },
        )

    engine = backend(handler)
    with privacy_context(FIXTURE_TENANT):
        for _ in range(2):
            assert (await engine.execute(fixture())).text == "host=" + HOST
    assert len(set(seen)) == 2


@pytest.mark.asyncio
async def test_denial(backend):
    with privacy_context("55555555-5555-5555-5555-555555555555"), pytest.raises(RuntimeError, match="denied"):
        await backend(lambda _: pytest.fail()).execute(fixture())


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["timeout", "unauthorized", "busy", "invalid_response", "unsupported_capability", "unavailable", "cancel"])
async def test_fail_closed(backend, case):
    calls = []

    async def handler(req):
        calls.append(req.method)
        if case == "cancel":
            raise asyncio.CancelledError
        if case == "timeout":
            await asyncio.sleep(1)
        if case == "unavailable":
            raise httpx.ConnectError("unavailable")
        if case == "unsupported_capability":
            return httpx.Response(200, json={})
        if req.method == "GET":
            return caps()
        return httpx.Response({"busy": 429, "unauthorized": 401}.get(case, 200), content=b"bad")

    with privacy_context(FIXTURE_TENANT):
        with pytest.raises(asyncio.CancelledError if case == "cancel" else RuntimeError, match=None if case == "cancel" else case):
            await backend(handler).execute(fixture(timeout=20 if case == "timeout" else 30000))
    assert calls.count("POST") <= 1


@pytest.mark.asyncio
@pytest.mark.skipif("SOC_ENGINE_KEY_FILE" not in os.environ, reason="requires isolated loopback engine")
async def test_loopback(monkeypatch, privacy_enabled):
    monkeypatch.setenv("AISOC_EVAL_BACKEND", "hermes")
    key = Path(os.environ["SOC_ENGINE_KEY_FILE"])
    engine = HermesRuntimeBackend(URL, key)
    async with httpx.AsyncClient(base_url=URL, trust_env=False) as client:
        assert (await client.get("/health")).json()["version"] == "1.0.7"
        for path in ("/health/detailed", "/v1/models", "/v1/capabilities"):
            assert (await client.get(path)).status_code == 401
            assert (await client.get(path, headers={"Authorization": "Bearer " + key.read_text().strip()})).status_code == 200
        assert (await client.post("/v1/soc/execute")).status_code == 401
        assert (await client.post("/v1/chat/completions")).status_code == 404
    with privacy_context(FIXTURE_TENANT):
        for profile in PROFILES:
            result = await engine.execute(fixture(profile))
            assert result.usage.input_tokens == 10 * PROFILES[profile].attempts
            if profile == "soc-tool-test":
                assert result.text == "Echo verified"
