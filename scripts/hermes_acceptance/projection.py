"""Feed on stdin to each isolated SOC container. No real model credentials."""

import asyncio
import logging
import os
import sys
from uuid import uuid4

logging.basicConfig(level=logging.INFO)
logging.getLogger("httpx").setLevel(logging.WARNING)
agents = sys.argv[1] == "agents"
if agents:
    from app.llm import safe_ainvoke
    from app.llm.factory import make_chat_model
    from app.privacy.context import PrivacyConfigurationError, async_privacy_context, current_privacy_gateway
    from app.runtime.engine.dispatch import FIXTURE, ExecutionError, evaluation
    from langchain_core.messages import HumanMessage, SystemMessage
else:
    from app._vendor.engine.dispatch import FIXTURE, ExecutionError, evaluation
    from app.services.privacy_llm import PrivacyEgressError, safe_chat_post


Denied = PrivacyConfigurationError if agents else PrivacyEgressError
content = "A03 projection host=canary.corp.example"


async def invoke(tenant):
    if agents:
        async with async_privacy_context(tenant):
            messages = [SystemMessage(content="Test"), HumanMessage(content=content)]
            response = await safe_ainvoke(make_chat_model("summary", workload="summary", max_tokens=512), messages)
            return response.content
    body = {"model": "synthetic", "messages": [{"role": "system", "content": "Test"}, {"role": "user", "content": content}]}
    response = await safe_chat_post(
        None, "https://fixture.invalid/v1/chat/completions", headers={}, body=body, tenant_id=tenant, workload="api"
    )
    return response.json()["choices"][0]["message"]["content"]


async def main():
    assert os.environ["AISOC_PRIVACY_REMOTE_URL"] == "http://gateway:8484"
    assert os.environ["AISOC_PRIVACY_BACKEND"] == "remote" and os.environ["AISOC_ENV"] == "test"
    async with evaluation(FIXTURE, FIXTURE) as run:
        cfg = run.settings
        assert cfg.backend == "native" and cfg.hermes_enabled and cfg.url == "http://agent-engine:8097"
        assert cfg.routes == dict.fromkeys(["api", "planner", "summary"], "hermes")
        assert cfg.roles == {"api": "summary", "summary": "summary", "planner": "recon"}
        assert (cfg.pool, cfg.connect_seconds, cfg.timeout_seconds, cfg.context_bytes, cfg.output_tokens) == (2, 2, 240, 524288, 16384)
        assert (cfg.iterations, cfg.attempts, cfg.retries, cfg.tool_calls) == (20, 21, 0, 1)
        assert cfg.telemetry and cfg.reasoning == "off" and not any([cfg.streaming, cfg.memory, cfg.compression, cfg.retention_seconds])
        try:
            await invoke(str(uuid4()))
        except Denied:
            assert not run.attempts
        else:
            raise AssertionError("unauthorized tenant accepted")
        if "restart" in sys.argv:
            for i in range(2):
                try:
                    await invoke(FIXTURE)
                except ExecutionError as exc:
                    print("interrupted", i, exc.code, flush=True)
                    if i:
                        assert exc.code == "unknown_completion"
                else:
                    raise AssertionError("unexpected completion")
            assert run.uncertain and run.attempts == 1 and run.events[-1].state == "unknown"
            return
        assert await invoke(FIXTURE) == "Protected canary.corp.example"
        assert run.attempts == 1 and run.events[-1].state == "completed" and run.events[-1].usage.attempts == 1
        if agents:
            try:
                current_privacy_gateway()
            except PrivacyConfigurationError:
                pass
            else:
                raise AssertionError("privacy context retained")
        print("PASS projection, restoration, isolation, configuration and accounting")


asyncio.run(main())
