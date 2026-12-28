"""Single protected turn. Only SOC can invoke the original provider client."""

import asyncio
import json
import os
import time
import re
from uuid import UUID, uuid4
from contextvars import ContextVar

import httpx

from .audit import emit
from .dispatch import SERVICE, ExecutionError, current
from .settings import RuntimeSettings
from .v2 import PROFILES, VERSION, Attempt, Identity, Message, Options, Result, Usage


provider_attempt: ContextVar[UUID | None] = ContextVar("protected_provider_attempt", default=None)


class AdmissionDenied(Exception):
    """The SOC guard stopped this attempt before provider dispatch."""


workflow_id: ContextVar[UUID | None] = ContextVar("hermes_workflow_id", default=None)
# A shared marker follows a coordinator attempt across child tasks.
workflow_uncertainty: ContextVar[dict | None] = ContextVar("hermes_workflow_uncertainty", default=None)


def bounded_body(config, profile, body):
    """Apply an explicit output ceiling to otherwise unbounded selected calls."""
    result = dict(body)
    if result.get("max_tokens") is None:
        result["max_tokens"] = min(config.output_tokens, PROFILES[profile].output)
    return result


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
        usage = data["usage"]
        cached = (usage.get("prompt_tokens_details") or {}).get("cached_tokens")
        reasoning = (usage.get("completion_tokens_details") or {}).get("reasoning_tokens")
        inputs, outputs = data["usage"]["prompt_tokens"], data["usage"]["completion_tokens"]
    else:
        if response.tool_calls or response.invalid_tool_calls or response.additional_kwargs.get("refusal"):
            raise ValueError
        text, reason = response.content, response.response_metadata["finish_reason"]
        usage = response.usage_metadata
        cached = (usage.get("input_token_details") or {}).get("cache_read")
        reasoning = (usage.get("output_token_details") or {}).get("reasoning")
        inputs, outputs = response.usage_metadata["input_tokens"], response.usage_metadata["output_tokens"]
    if usage.get("total_tokens", inputs + outputs) != inputs + outputs:
        raise ValueError("inconsistent usage")
    if reason != "stop" or not text.strip() or outputs > request.options.max_tokens or outputs < 1 or inputs < 1:
        raise ValueError
    return Result(
        **{k: getattr(request, k) for k in Identity.model_fields},
        state="completed",
        text=text,
        usage=Usage(attempts=1, input_tokens=inputs, output_tokens=outputs, cached_tokens=cached, reasoning_tokens=reasoning, tool_calls=0, auxiliary_calls=0),
    )


async def execute(config, profile, body, guidance, invoke, *, run_id=None):
    started = time.monotonic()
    model = body.get("model") if isinstance(body, dict) else None
    if not isinstance(model, str) or not re.fullmatch(r"[a-zA-Z0-9._/-]{1,96}", model):
        model = None
    request = None
    called = False
    uncertainty = workflow_uncertainty.get()
    if uncertainty is not None and uncertainty.get("uncertain"):
        raise ExecutionError("unknown_completion")
    try:
        if (
            not config.operational
            or config.select(profile) != "hermes"
            or not guidance
            or body["messages"][0]["content"] != guidance
            or not body["model"]
            or body.keys() - {"messages", "model", "temperature", "max_tokens", "response_format"}
            or body.get("response_format") not in (None, {"type": "json_object"}, {"type": "text"})
            or body["max_tokens"] > config.output_tokens
        ):
            raise ValueError
        request = Attempt(
            version=VERSION,
            run_id=run_id or workflow_id.get() or uuid4(),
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
            async with client.stream("GET", "/v1/capabilities") as discovery:
                discovery.raise_for_status()
                data = bytearray()
                async for chunk in discovery.aiter_bytes():
                    if len(data) + len(chunk) > 65536:
                        raise ValueError
                    data.extend(chunk)
                caps = json.loads(data)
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
                    part = await anext(chunks)
                    if len(part) + len(signal) > 37:
                        raise ValueError
                    signal.extend(part)
                if signal != (str(request.attempt_id) + "\n").encode():
                    raise ValueError
                called = True
                token = provider_attempt.set(request.attempt_id)
                try:
                    response = await invoke()
                finally:
                    provider_attempt.reset(token)
                expected = completion(request, response)
                async with client.stream("POST", "/v1/soc/result", content=expected.model_dump_json()) as receipt:
                    if receipt.status_code != 204:
                        raise ValueError
                final = bytearray()
                async for chunk in chunks:
                    final.extend(chunk)
                    if len(final) > 524288:
                        raise ValueError
                if Result.model_validate_json(bytes(final)) != expected:
                    raise ValueError
    except AdmissionDenied as exc:
        emit(SERVICE, "denied", identity=request, error="admission_denied", started=started, retries=0)
        raise exc.__cause__ or exc
    except asyncio.CancelledError:
        if called and uncertainty is not None:
            uncertainty["uncertain"] = True
        emit(SERVICE, "cancelled", identity=request, error="cancelled", started=started, retries=0)
        raise
    except Exception:
        if called and uncertainty is not None:
            uncertainty["uncertain"] = True
        code = "unknown_completion" if called else "engine_denied"
        emit(SERVICE, "failed", identity=request, error=code, started=started, retries=0)
        raise ExecutionError(code) from None
    emit(SERVICE, "completed", identity=request, usage=expected.usage, started=started, model=model, retries=0)
    return response
