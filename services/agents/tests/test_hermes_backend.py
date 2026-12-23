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
        headers = {"Authorization": "Bearer " + key.read_text().strip()}
        assert (await client.post("/v1/soc/execute", headers=headers, json={})).status_code == 400
        payload = fixture(timeout=50).model_dump(mode="json")
        payload["messages"].insert(0, {"role": "system", "content": "Synthetic guidance"})
        assert (await client.post("/v1/soc/execute", headers=headers, json=payload)).status_code == 504
    with privacy_context(FIXTURE_TENANT):
        for profile in PROFILES:
            result = await engine.execute(fixture(profile))
            assert result.usage.input_tokens == 10 * PROFILES[profile].attempts
            if profile == "soc-tool-test":
                assert result.text == "Echo verified"
    from app.runtime.evaluation.engine import evaluate_fixture

    summary, triage = await evaluate_fixture()
    assert summary.text == "Synthetic summary"
    assert triage.status == "success" and triage.confidence == 0.75
    assert triage.findings[0].statement == "classification=synthetic"


@pytest.mark.asyncio
async def test_admission_denied(backend):
    def deny(*args):
        raise RuntimeError("no_budget")

    engine = backend(lambda _: pytest.fail())
    engine.admit = deny
    with privacy_context(FIXTURE_TENANT), pytest.raises(RuntimeError, match="no_budget"):
        await engine.execute(fixture())


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["wrong_run", "missing_usage", "failed", "over_budget"])
async def test_response_integrity(backend, case):
    def handler(req):
        if req.method == "GET":
            return caps()
        data = json.loads(req.content)
        return httpx.Response(
            200,
            json={
                "version": data["version"],
                "run_id": data["correlation_id"] if case == "wrong_run" else data["run_id"],
                "correlation_id": data["correlation_id"],
                "model": "fixture-summary",
                "text": "" if case == "failed" else "summary",
                "state": "failed" if case == "failed" else "completed",
                "error": "provider" if case == "failed" else None,
                "usage": {
                    "attempts": 2 if case == "over_budget" else 1,
                    "input_tokens": None if case == "missing_usage" else 2,
                    "output_tokens": 2,
                },
            },
        )

    expected = {"failed": "provider", "missing_usage": "invalid_usage"}.get(case, "invalid_response")
    with privacy_context(FIXTURE_TENANT), pytest.raises(RuntimeError, match=expected) as exc:
        await backend(handler).execute(fixture())
    if case == "failed":
        assert exc.value.usage.attempts == 1


@pytest.mark.asyncio
async def test_bad_projection(backend, monkeypatch):
    async def broken(messages):
        return messages

    with privacy_context(FIXTURE_TENANT) as session:
        monkeypatch.setattr(session.gateway, "encode_messages", broken)
        with pytest.raises(RuntimeError, match="invalid_projection"):
            await backend(lambda _: pytest.fail()).execute(fixture())
