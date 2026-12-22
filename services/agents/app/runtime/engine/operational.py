"""Single protected turn. Only SOC can invoke the original provider client."""

import asyncio
import os
from uuid import UUID, uuid4

import httpx

from .audit import emit
from .dispatch import ExecutionError, current
from .settings import RuntimeSettings
from .v2 import PROFILES, VERSION, Attempt, Identity, Message, Options, Result, Usage


def selected(profile, tenant, remote):
    if not profile or not os.getenv("AISOC_RUNTIME_OPERATIONAL"):
        return None
    config = RuntimeSettings()
    if not config.operational or config.routes.get(profile) != "hermes":
        return None
    try:
        workspace = UUID(str(tenant))
    except ValueError:
        raise ExecutionError("missing_workspace") from None
    if workspace not in config.workspaces:
        return None
    if not remote or current.get() is not None:
        raise ExecutionError("projection_required")
    return config


def completion(request, response):
    if isinstance(response, httpx.Response):
        response.raise_for_status()
        data = response.json()
        (choice,) = data["choices"]
        message = choice["message"]
        if message.get("tool_calls") or message.get("function_call") or message.get("refusal") or message["role"] != "assistant":
            raise ValueError
        text, reason = message["content"], choice["finish_reason"]
        inputs, outputs = data["usage"]["prompt_tokens"], data["usage"]["completion_tokens"]
    else:
        if response.tool_calls or response.invalid_tool_calls or response.additional_kwargs.get("refusal"):
            raise ValueError
        text, reason = response.content, response.response_metadata["finish_reason"]
        inputs, outputs = response.usage_metadata["input_tokens"], response.usage_metadata["output_tokens"]
    if reason != "stop" or not text.strip() or outputs > request.options.max_tokens or outputs < 1 or inputs < 1:
        raise ValueError
    return Result(
        **{k: getattr(request, k) for k in Identity.model_fields},
        state="completed",
        text=text,
        usage=Usage(attempts=1, input_tokens=inputs, output_tokens=outputs, tool_calls=0, auxiliary_calls=0),
    )


async def execute(config, profile, body, guidance, invoke):
    request = None
    called = False
    try:
        if (
            not guidance
            or body["messages"][0]["content"] != guidance
            or not body["model"]
            or body.keys() - {"messages", "model", "temperature", "max_tokens"}
            or body["max_tokens"] > config.output_tokens
        ):
            raise ValueError
        request = Attempt(
            version=VERSION,
            run_id=uuid4(),
            turn_id=uuid4(),
            attempt_id=uuid4(),
            profile=profile,
            role=PROFILES[profile].role,
            timeout_ms=int(config.timeout_seconds * 1000),
            messages=tuple(Message.model_validate(m) for m in body["messages"]),
            options=Options(max_tokens=body["max_tokens"], temperature=body.get("temperature")),
        )
        if sum(len(m.content.encode()) for m in request.messages) > config.context_bytes:
            raise ValueError
        async with (
            asyncio.timeout(config.timeout_seconds),
            httpx.AsyncClient(
                base_url=config.url,
                trust_env=False,
                headers={"Authorization": "Bearer " + config.service_key()},
                timeout=httpx.Timeout(config.timeout_seconds, connect=config.connect_seconds),
                limits=httpx.Limits(max_connections=2),
            ) as client,
        ):
            caps = (await client.get("/v1/capabilities")).raise_for_status().json()
            if (
                "soc" in caps
                or caps.get("auth") != {"type": "bearer", "required": True}
                or caps.get("soc_v2") != {"version": VERSION, "profiles": sorted(PROFILES), "provider": "soc"}
            ):
                raise ValueError
            async with client.stream(
                "POST", "/v1/soc/execute", headers={"X-SOC-Provider": "soc"}, content=request.model_dump_json()
            ) as stream:
                stream.raise_for_status()
                chunks = stream.aiter_bytes()
                signal = bytearray()
                while len(signal) < 37:
                    signal.extend(await anext(chunks))
                if signal != (str(request.attempt_id) + "\n").encode():
                    raise ValueError
                called = True
                response = await invoke()
                expected = completion(request, response)
                if (await client.post("/v1/soc/result", content=expected.model_dump_json())).status_code != 204:
                    raise ValueError
                final = bytearray()
                async for chunk in chunks:
                    final.extend(chunk)
                    if len(final) > 524288:
                        raise ValueError
                if Result.model_validate_json(bytes(final)) != expected:
                    raise ValueError
    except asyncio.CancelledError:
        emit("soc", "cancelled", identity=request, error="cancelled")
        raise
    except Exception:
        code = "unknown_completion" if called else "engine_denied"
        emit("soc", "failed", identity=request, error=code)
        raise ExecutionError(code) from None
    emit("soc", "completed", identity=request, usage=expected.usage)
    return response
