"""Private, synthetic-only Hermes transport below the SOC privacy boundary."""

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

from app.llm import safe_ainvoke
from app.privacy.context import current_privacy_gateway, production_environment
from app.privacy.gateway import PRIVACY_SYSTEM_GUIDANCE, PrivacyGateway

from .backend import RuntimeError, messages, selected_backend
from .contract import PROFILES, ExecutionRequest, ExecutionResult, Message

FIXTURE_TENANT = "44444444-4444-4444-4444-444444444444"


class HermesRuntimeBackend:
    def __init__(self, endpoint: str, key_file: Path, *, transport=None, admit_provider_call=None):
        if endpoint not in {"http://127.0.0.1:8097", "http://agent-engine:8097"}:
            raise RuntimeError("unsupported_endpoint")
        self.endpoint = endpoint
        self.key = key_file.read_text().strip()
        if len(self.key) < 32 or not self.key.isascii() or not self.key.isalnum():
            raise RuntimeError("invalid_key")
        self.transport = transport
        self.admit = admit_provider_call

    async def execute(self, request: ExecutionRequest) -> ExecutionResult:
        gateway = current_privacy_gateway()
        if (
            selected_backend() != "hermes"
            or production_environment()
            or not isinstance(gateway, PrivacyGateway)
            or gateway.tenant_id != FIXTURE_TENANT
        ):
            raise RuntimeError("denied")
        if len(request.messages) != 2 or (self.admit and PROFILES[request.profile].tools):
            raise RuntimeError("unsupported_invocation")
        turn = _ProtectedTurn(self, request)
        try:
            async with asyncio.timeout(request.budget.timeout_ms / 1000):
                # Empty runtime config bypasses the content cache for qualification.
                response = await safe_ainvoke(turn, messages(request), config={}, admit_provider_call=self.admit)
        except (TimeoutError, httpx.TimeoutException):
            raise RuntimeError("timeout") from None
        except httpx.HTTPError:
            raise RuntimeError("unavailable") from None
        if turn.result is None:
            raise RuntimeError("missing_attempt")
        return ExecutionResult.model_validate({**dict(turn.result), "text": response.content})


class _ProtectedTurn:
    def __init__(self, backend: HermesRuntimeBackend, request: ExecutionRequest):
        self.backend = backend
        self.request = request
        self.deadline = asyncio.get_running_loop().time() + request.budget.timeout_ms / 1000
        self.model = "fixture-" + request.role
        self.result: ExecutionResult | None = None

    async def ainvoke(self, projected: list[Any], *, config: dict) -> AIMessage:
        if (
            len(projected) != 3
            or projected[0].content != PRIVACY_SYSTEM_GUIDANCE
            or not all(isinstance(m, SystemMessage) for m in projected[:2])
            or not isinstance(projected[-1], HumanMessage)
        ):
            raise RuntimeError("invalid_projection")
        wire = self.request.model_copy(
            update={
                "messages": tuple(Message(role="system" if isinstance(m, SystemMessage) else "user", content=m.content) for m in projected)
            }
        )
        async with httpx.AsyncClient(
            base_url=self.backend.endpoint,
            trust_env=False,
            transport=self.backend.transport,
            limits=httpx.Limits(max_connections=1),
            headers={"Authorization": "Bearer " + self.backend.key},
            timeout=httpx.Timeout(wire.budget.timeout_ms / 1000, connect=2),
        ) as client:
            try:
                caps = json.loads(await self._send(client, "GET", "/v1/capabilities"))
                if (
                    not isinstance(caps, dict)
                    or caps.get("auth") != {"type": "bearer", "required": True}
                    or caps.get("soc") != {"version": wire.version, "profiles": sorted(PROFILES), "synthetic": True}
                ):
                    raise RuntimeError("unsupported_capability")
                remaining = int((self.deadline - asyncio.get_running_loop().time()) * 1000)
                if remaining < 1:
                    raise RuntimeError("timeout")
                wire = wire.model_copy(update={"budget": wire.budget.model_copy(update={"timeout_ms": remaining})})
                raw = await self._send(client, "POST", "/v1/soc/execute", wire.model_dump_json())
                result = ExecutionResult.model_validate_json(raw)
            except ValueError:
                raise RuntimeError("invalid_response") from None
        policy = PROFILES[wire.profile]
        usage = result.usage
        if (
            result.run_id != wire.run_id
            or result.correlation_id != wire.correlation_id
            or result.model != self.model
            or usage.attempts > policy.attempts
            or usage.tool_calls > policy.tools
        ):
            raise RuntimeError("invalid_response")
        if result.error:
            raise RuntimeError(result.error, usage)
        if (
            usage.attempts != policy.attempts
            or usage.tool_calls != policy.tools
            or usage.input_tokens is None
            or usage.output_tokens is None
        ):
            raise RuntimeError("invalid_usage")
        self.result = result
        return AIMessage(
            content=result.text,
            usage_metadata={
                "input_tokens": usage.input_tokens,
                "output_tokens": usage.output_tokens,
                "total_tokens": usage.input_tokens + usage.output_tokens,
            },
        )

    @staticmethod
    async def _send(client, method, path, body=None):
        async with client.stream(method, path, content=body, headers={"Content-Type": "application/json"}) as response:
            if response.status_code != 200:
                raise RuntimeError(
                    {401: "unauthorized", 403: "denied", 429: "busy", 504: "timeout", 400: "invalid"}.get(
                        response.status_code, "unavailable"
                    )
                )
            data = bytearray()
            async for chunk in response.aiter_bytes():
                if len(data) + len(chunk) > 131072:
                    raise RuntimeError("invalid_response")
                data.extend(chunk)
            return bytes(data)
