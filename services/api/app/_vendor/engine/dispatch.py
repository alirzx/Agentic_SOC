"""Shared SOC attempt dispatcher. Only explicit, scoped synthetic evaluations can activate it."""

import asyncio
import os
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Literal
from uuid import UUID, uuid4

import httpx

from .audit import emit
from .settings import RuntimeSettings
from .v2 import PROFILES, VERSION, Attempt, Identity, Message, Observation, Options, Result, Usage

SERVICE = "api" if "._vendor." in __name__ else "agents"
FIXTURE = "11111111-1111-1111-1111-111111111111"
NativeFixture = Callable[[Attempt], Awaitable[Result]]


class ExecutionError(Exception):
    def __init__(self, code: str, usage: Usage | None = None):
        self.code = code
        self.usage = usage
        super().__init__(code)


@dataclass(frozen=True)
class Event:
    identity: Identity
    state: Literal["started", "completed", "failed", "cancelled", "unknown"]
    usage: Usage | None = None


def _authorize(tenant: str, workspace: str) -> None:
    if (
        tenant != FIXTURE
        or workspace != FIXTURE
        or os.getenv("AISOC_ENV") != "test"
        or any(os.getenv(k, "").strip().lower() in {"prod", "production"} for k in ("ENV", "ENVIRONMENT", "APP_ENV"))
    ):
        raise ExecutionError("denied")


class Run:
    def __init__(self, settings: RuntimeSettings, workspace: str, native: NativeFixture | None):
        self.settings = settings
        self.workspace = workspace
        self.native = native
        self.id = uuid4()
        self.events: list[Event] = []
        self.turns: dict[UUID, str] = {}
        self.retryable: set[UUID] = set()
        self.attempts = self.retries = self.repairs = self.tools = 0
        self.client: httpx.AsyncClient | None = None
        self.closed = False
        self.uncertain = False
        self.deadline = float("inf")  # Domain owner supplies the workflow deadline.

    def lookup(self, run_id: UUID, name: str, arguments: dict) -> Observation:
        """One synthetic evidence lookup, never forwarded to an external tool."""
        if self.closed or self.uncertain or current.get() is not self or self.id != run_id or name != "test.lookup_fixture":
            raise ExecutionError("denied")
        if self.tools >= self.settings.tool_calls:
            raise ExecutionError("tool_limit")
        if arguments != {"evidence_id": "fixture-1"}:
            raise ExecutionError("invalid_arguments")
        self.tools += 1
        return Observation(
            run_id=self.id, tool="test.lookup_fixture", evidence_id="fixture-1", observed_at="2025-01-02T03:04:05Z", status="observed"
        )

    async def execute(
        self,
        tenant: str,
        profile: str,
        messages: list[dict],
        options: Options,
        *,
        timeout: float | None = None,
        repair_of: UUID | None = None,
        retry_of: UUID | None = None,
    ) -> Result:
        _authorize(tenant, self.workspace)
        if current.get() is not self or self.closed or profile not in PROFILES:
            raise ExecutionError("denied")
        if self.uncertain:
            raise ExecutionError("unknown_completion")
        s = self.settings
        policy = PROFILES[profile]
        followup = retry_of or repair_of
        if self.attempts >= s.attempts or (not followup and len(self.turns) >= s.iterations):
            raise ExecutionError("budget")
        if retry_of and (
            repair_of or self.turns.get(retry_of) != profile or retry_of not in self.retryable or self.retries + self.repairs >= s.retries
        ):
            raise ExecutionError("retry_denied")
        if repair_of and (
            self.turns.get(repair_of) != profile
            or self.retries + self.repairs >= s.retries
            or not any(e.identity.turn_id == repair_of and e.state == "completed" for e in self.events)
        ):
            raise ExecutionError("repair_denied")
        if options.max_tokens is None:
            options = options.model_copy(update={"max_tokens": min(s.output_tokens, policy.output)})
        if options.max_tokens is not None and options.max_tokens > s.output_tokens:
            raise ExecutionError("output_limit")
        now = asyncio.get_running_loop().time()
        remaining = self.deadline - now
        limit = int(1000 * min(remaining, s.timeout_seconds, timeout if timeout is not None else s.timeout_seconds))
        if limit < 1:
            raise ExecutionError("timeout")
        identity = Identity(
            version=VERSION, run_id=self.id, turn_id=followup or uuid4(), attempt_id=uuid4(), profile=profile, role=policy.role
        )
        try:
            request = Attempt(
                **dict(identity),
                reason="repair" if repair_of else "retry" if retry_of else "initial",
                timeout_ms=limit,
                messages=tuple(Message.model_validate(m) for m in messages),
                options=options,
            )
        except ValueError:
            raise ExecutionError("invalid_request") from None
        if sum(len(m.content.encode()) for m in request.messages) > s.context_bytes:
            raise ExecutionError("context_limit")
        backend = s.select(profile)
        self.turns[identity.turn_id] = profile
        self.attempts += 1
        self.repairs += int(bool(repair_of))
        self.retries += int(bool(retry_of))
        self.retryable.discard(identity.turn_id)
        started = time.monotonic()
        category = None
        if s.telemetry:
            emit(SERVICE, "started", identity=identity, backend=backend, model=s.local_model, retries=self.retries)
            self.events.append(Event(identity, "started"))
        usage = None
        state: Literal["completed", "failed", "cancelled", "unknown"] = "unknown"
        try:
            deadline = now + limit / 1000
            async with asyncio.timeout_at(deadline):
                if backend == "hermes":
                    result = await self._remote(request, deadline)
                elif self.native:
                    result = await self.native(request)
                else:
                    raise ExecutionError("native_fixture_required")
            if any(getattr(result, k) != v for k, v in identity):
                raise ExecutionError("correlation")
            usage = result.usage
            if asyncio.get_running_loop().time() >= deadline or self.closed or self.uncertain:
                raise ExecutionError("late", usage)
            if (
                usage.output_tokens is not None
                and request.options.max_tokens is not None
                and usage.output_tokens > request.options.max_tokens
            ):
                raise ExecutionError("invalid_usage", usage)
            if result.error:
                # A caller may explicitly re-enter privacy only for a known pre-provider failure.
                if result.error == "provider" and usage.attempts == 0 and usage.tool_calls == usage.auxiliary_calls == 0:
                    self.retryable.add(identity.turn_id)
                state = "failed"
                raise ExecutionError(result.error, usage)
            state = "completed"
            return result
        except ExecutionError as exc:
            category = (
                exc.code
                if exc.code
                in {
                    "provider",
                    "denied",
                    "invalid",
                    "limit",
                    "correlation",
                    "late",
                    "invalid_usage",
                    "disabled",
                    "capability",
                    "timeout",
                    "unauthorized",
                    "duplicate",
                    "busy",
                    "invalid_response",
                    "native_fixture_required",
                }
                else "unknown"
            )
            raise
        except asyncio.CancelledError:
            category = "cancelled"
            state = "cancelled"
            raise
        except (TimeoutError, httpx.TimeoutException):
            category = "timeout"
            raise ExecutionError(category, usage) from None
        except httpx.HTTPError:
            category = "unavailable"
            raise ExecutionError(category, usage) from None
        except ValueError:
            category = "invalid_response"
            raise ExecutionError(category, usage) from None
        finally:
            if state in {"unknown", "cancelled"}:
                self.uncertain = True
            self.events.append(Event(identity, state, usage))
            if s.telemetry:
                emit(
                    SERVICE,
                    state,
                    identity=identity,
                    backend=backend,
                    model=s.local_model,
                    retries=self.retries,
                    started=started,
                    error=category,
                    usage=usage,
                )

    async def _remote(self, request: Attempt, deadline: float) -> Result:
        if not self.client or not self.settings.hermes_enabled:
            raise ExecutionError("disabled")
        caps = await self._send("GET", "/v1/capabilities")
        data = httpx.Response(200, content=caps).json()
        model = self.settings.local_model
        expected = {"version": VERSION, "profiles": sorted(PROFILES), **({"local_model": model} if model else {"synthetic": True})}
        if not isinstance(data, dict) or data.get("auth") != {"type": "bearer", "required": True} or data.get("soc_v2") != expected:
            raise ExecutionError("capability")
        left = int(1000 * (deadline - asyncio.get_running_loop().time()))
        if left <= 0:
            raise ExecutionError("timeout")
        wire = request.model_copy(update={"timeout_ms": min(left, request.timeout_ms)})
        raw = await self._send("POST", "/v1/soc/execute", wire.model_dump_json())
        return Result.model_validate_json(raw)

    async def _send(self, method, path, content=None):
        if not self.client:
            raise ExecutionError("disabled")
        async with self.client.stream(method, path, content=content, headers={"Content-Type": "application/json"}) as response:
            if response.status_code != 200:
                raise ExecutionError(
                    {400: "invalid", 401: "unauthorized", 409: "duplicate", 429: "busy", 504: "timeout"}.get(
                        response.status_code, "unknown"
                    )
                )
            body = bytearray()
            async for chunk in response.aiter_bytes():
                if len(body) + len(chunk) > 524288:
                    raise ExecutionError("invalid_response")
                body.extend(chunk)
            return bytes(body)

    async def http(self, tenant: str, profile: str, body: dict, timeout: float | None = None) -> httpx.Response:
        if set(body) - {"model", "messages", "temperature", "max_tokens", "reasoning_effort"}:
            raise ExecutionError("unsupported_options")
        options = Options.model_validate({k: v for k, v in body.items() if k not in {"model", "messages"}})
        result = await self.execute(tenant, profile, body["messages"], options, timeout=timeout)
        data = {
            "model": body["model"],
            "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": result.text}}],
            "usage": {"prompt_tokens": result.usage.input_tokens, "completion_tokens": result.usage.output_tokens},
        }
        return httpx.Response(200, json=data, request=httpx.Request("POST", "http://fixture.invalid/v1/soc/execute"))


current: ContextVar[Run | None] = ContextVar("protected_fixture_run", default=None)


@asynccontextmanager
async def evaluation(tenant: str, workspace: str, *, native: NativeFixture | None = None, transport=None) -> AsyncIterator[Run]:
    _authorize(tenant, workspace)
    if current.get() is not None:
        raise ExecutionError("nested_runtime")
    settings = RuntimeSettings()
    if settings.operational:
        raise ExecutionError("evaluation_disabled")
    run = Run(settings, workspace, native)
    if settings.hermes_enabled:
        try:
            key = settings.service_key()
        except (ValueError, OSError):
            raise ExecutionError("invalid_key") from None
        run.client = httpx.AsyncClient(
            base_url=settings.url,
            headers={"Authorization": "Bearer " + key, **({"X-SOC-Local-Model": settings.local_model} if settings.local_model else {})},
            trust_env=False,
            transport=transport,
            limits=httpx.Limits(max_connections=settings.pool),
            timeout=httpx.Timeout(settings.timeout_seconds, connect=settings.connect_seconds),
        )
    token = current.set(run)
    try:
        yield run
    finally:
        run.closed = True
        current.reset(token)
        if run.client:
            await run.client.aclose()
