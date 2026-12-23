"""Bounded synthetic tests of protected attempts and process admission."""

import asyncio
import os
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from app.llm import safe_ainvoke
from app.llm.factory import make_chat_model
from app.privacy.context import async_privacy_context
from app.privacy.remote import RemotePrivacyBackend, RemotePrivacyError
from app.runtime.engine.dispatch import FIXTURE, ExecutionError, evaluation
from app.runtime.engine.v2 import PROFILES, VERSION, Attempt, Identity, Options, Result, Usage
from langchain_core.messages import HumanMessage, SystemMessage

from tests.remote_privacy_fakes import FakePrivacyClient

pytestmark = pytest.mark.asyncio


def messages(text):
    return [{"role": "system", "content": "privacy"}, {"role": "system", "content": "SOC"}, {"role": "user", "content": text}]


def complete(req):
    return Result(
        **{k: getattr(req, k) for k in Identity.model_fields},
        state="completed",
        text=req.messages[-1].content,
        usage=Usage(attempts=1, input_tokens=10, output_tokens=2, tool_calls=0, auxiliary_calls=0),
    )


async def invoke(run, **kw):
    return await run.execute(FIXTURE, "summary", messages("test"), Options(max_tokens=32), **kw)


async def test_remote_failure(monkeypatch, privacy_enabled):
    monkeypatch.setenv("AISOC_PRIVACY_BACKEND", "remote")
    client = FakePrivacyClient(fail="encode")
    backend = RemotePrivacyBackend(tenant_id=FIXTURE, base_url="https://privacy.synthetic.test", api_key="synthetic", client=client)
    async with async_privacy_context(FIXTURE, remote_backend=backend):
        async with evaluation(FIXTURE, FIXTURE) as run:
            with pytest.raises(RemotePrivacyError):
                await safe_ainvoke(
                    make_chat_model("summary", workload="summary"),
                    [SystemMessage(content="Test"), HumanMessage(content="dc01.corp.example")],
                )
            assert run.attempts == 0 and not run.events
    assert client.deleted


@pytest.mark.parametrize(
    "case", ["unavailable", "capability", "correlation", "invalid_response", "provider", "duplicate", "unknown", "timeout"]
)
async def test_failure(monkeypatch, tmp_path, case):
    path = tmp_path / "key"
    path.write_text(uuid4().hex)
    monkeypatch.setenv("AISOC_RUNTIME_HERMES_ENABLED", "true")
    monkeypatch.setenv("AISOC_RUNTIME_KEY_FILE", str(path))
    monkeypatch.setenv("AISOC_RUNTIME_BACKEND", "hermes")
    posts = []

    def handler(http):
        if http.method == "GET":
            if case == "unavailable":
                raise httpx.ConnectError("unavailable")
            if case == "capability":
                return httpx.Response(200, json={})
            return httpx.Response(
                200,
                json={
                    "auth": {"type": "bearer", "required": True},
                    "soc_v2": {"version": VERSION, "profiles": sorted(PROFILES), "synthetic": True},
                },
            )
        req = Attempt.model_validate_json(http.content)
        posts.append(req.attempt_id)
        if case in {"duplicate", "unknown", "timeout"}:
            return httpx.Response({"duplicate": 409, "unknown": 502, "timeout": 504}[case])
        data = complete(req).model_dump(mode="json")
        if case == "provider":
            data.update(state="failed", error="provider", text="")
        elif case == "correlation":
            data.update(run_id=str(uuid4()))
        else:
            data.update(extra=True)
        return httpx.Response(200, json=data)

    async with evaluation(FIXTURE, FIXTURE, transport=httpx.MockTransport(handler)) as run:
        with pytest.raises(ExecutionError, match=case) as err:
            await invoke(run)
        if case == "provider":
            assert run.events[-1].state == "failed" and err.value.usage.input_tokens == 10
        else:
            assert run.events[-1].state == "unknown" and run.events[-1].usage is None
            with pytest.raises(ExecutionError, match="unknown_completion"):
                await invoke(run)
        assert len(posts) == int(case not in {"unavailable", "capability"})


@pytest.mark.parametrize("late", [True, False])
async def test_cancel_and_late(late):
    entered = asyncio.Event()

    async def provider(req):
        entered.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            if late:
                return complete(req)
            raise

    async with evaluation(FIXTURE, FIXTURE, native=provider) as run:
        if late:
            with pytest.raises(ExecutionError, match="late"):
                await invoke(run, timeout=0.01)
            assert run.events[-1].usage.output_tokens == 2
        else:
            task = asyncio.create_task(invoke(run))
            await asyncio.wait_for(entered.wait(), 1)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert run.events[-1].state == "cancelled"
        assert run.uncertain


async def test_isolation():
    async def provider(req):
        await asyncio.sleep(0)
        return complete(req)

    async def one(label):
        async with evaluation(FIXTURE, FIXTURE, native=provider) as run:
            args = {"evidence_id": "fixture-1"}
            for run_id, name, params in (
                (uuid4(), "test.lookup_fixture", args),
                (run.id, "unknown", args),
                (run.id, "test.lookup_fixture", {}),
            ):
                with pytest.raises(ExecutionError):
                    run.lookup(run_id, name, params)
            obs = run.lookup(run.id, "test.lookup_fixture", args)
            with pytest.raises(ExecutionError, match="tool_limit"):
                run.lookup(run.id, "test.lookup_fixture", args)
            result = await run.execute(FIXTURE, "copilot", messages(label), Options())
            assert result.text == label and run.attempts == run.tools == 1 and result.run_id == obs.run_id
            return run.id

    a, b = await asyncio.gather(one("one"), one("two"))
    assert a != b


@pytest.mark.skipif("SOC_ENGINE_KEY_FILE" not in os.environ, reason="loopback not provisioned")
async def test_process_limits():
    def payload(profile):
        return {
            "version": VERSION,
            "run_id": str(uuid4()),
            "turn_id": str(uuid4()),
            "attempt_id": str(uuid4()),
            "profile": profile,
            "role": PROFILES[profile].role,
            "messages": messages(profile),
            "timeout_ms": 45000,
            "options": {"max_tokens": 64},
        }

    key = Path(os.environ["SOC_ENGINE_KEY_FILE"]).read_text().strip()
    url = "/v1/soc/execute"
    async with httpx.AsyncClient(
        base_url="http://127.0.0.1:8097", headers={"Authorization": "Bearer " + key}, trust_env=False, timeout=50
    ) as client:
        # Exercise the configured single-slot deployment default.
        jobs = [payload("summary")]
        tasks = [asyncio.create_task(client.post(url, json=job)) for job in jobs]
        await asyncio.sleep(0.2)
        assert (await client.post(url, json=payload("summary"))).status_code == 429
        for response, job in zip(await asyncio.gather(*tasks), jobs, strict=True):
            result = Result.model_validate_json(response.content)
            assert str(result.run_id) == job["run_id"] and result.text == "Synthetic " + job["profile"]
            assert (await client.post(url, json=job)).status_code == 409
        slow = payload("summary")
        slow["timeout_ms"] = 50
        assert (await client.post(url, json=slow)).status_code == 504
        assert (await client.post(url, json=slow)).status_code == 409


async def test_protected_explicit_retry(monkeypatch, privacy_enabled):
    monkeypatch.setenv("AISOC_PRIVACY_BACKEND", "remote")
    monkeypatch.setenv("AISOC_RUNTIME_RETRIES", "1")
    client = FakePrivacyClient()
    backend = RemotePrivacyBackend(tenant_id=FIXTURE, base_url="https://privacy.synthetic.test", api_key="synthetic", client=client)
    calls = []

    async def provider(req):
        calls.append(req)
        assert "dc01.corp.example" not in req.model_dump_json()
        if len(calls) == 1:
            return Result(
                **{k: getattr(req, k) for k in Identity.model_fields},
                state="failed",
                text="",
                error="provider",
                usage=Usage(attempts=0, tool_calls=0, auxiliary_calls=0),
            )
        return complete(req)

    async with async_privacy_context(FIXTURE, remote_backend=backend):
        async with evaluation(FIXTURE, FIXTURE, native=provider) as run:
            model = make_chat_model("summary", workload="summary")
            data = [SystemMessage(content="Test"), HumanMessage(content="dc01.corp.example")]
            with pytest.raises(ExecutionError, match="provider"):
                await safe_ainvoke(model, data)
            turn = run.events[-1].identity.turn_id
            restored = await safe_ainvoke(model, data, runtime_retry_of=turn)
            assert restored.content == "dc01.corp.example"
            assert sum(name == "encode" for name, _ in client.calls) >= 2
            assert run.retries == 1 and run.attempts == 2 and len(run.turns) == 1
            assert calls[1].reason == "retry" and calls[0].attempt_id != calls[1].attempt_id
            with pytest.raises(ExecutionError, match="retry_denied"):
                await safe_ainvoke(model, data, runtime_retry_of=turn)
            assert len(calls) == 2


async def test_named_message_rejected(privacy_enabled):
    from app.privacy.context import privacy_context

    with privacy_context(FIXTURE):
        async with evaluation(FIXTURE, FIXTURE) as run:
            model = make_chat_model("summary", workload="summary")
            data = [SystemMessage(content="Test"), HumanMessage(content="test", name="unsupported")]
            with pytest.raises(ExecutionError, match="unsupported"):
                await safe_ainvoke(model, data)
            assert not run.events
