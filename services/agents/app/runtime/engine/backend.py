"""One protected invocation. Domain validation and repair stay with the caller."""

import asyncio
import os
from typing import Any, Protocol

from langchain_core.messages import HumanMessage, SystemMessage

from app.llm import safe_ainvoke
from app.llm.factory import make_chat_model

from .contract import ExecutionMode, ExecutionRequest, ExecutionResult, UsageRecord


class RuntimeError(Exception):
    def __init__(self, code: str, usage: UsageRecord | None = None):
        super().__init__(code)
        self.code = code
        self.usage = usage  # None means unknown, never permission to replay.


class RuntimeBackend(Protocol):
    async def execute(self, request: ExecutionRequest) -> ExecutionResult: ...


def selected_backend() -> str:
    name = os.getenv("AISOC_EVAL_BACKEND", "native")
    if name == "native" or (name == "hermes" and os.getenv("AISOC_ENV") == "test"):
        return name
    raise RuntimeError("unsupported_backend")


def messages(request: ExecutionRequest) -> list[Any]:
    return [(SystemMessage if m.role == "system" else HumanMessage)(content=m.content) for m in request.messages]


class NativeRuntimeBackend:
    def __init__(self, *, factory=make_chat_model, admit_provider_call=None):
        self.factory = factory
        self.admit = admit_provider_call

    async def execute(self, request: ExecutionRequest) -> ExecutionResult:
        if request.mode == ExecutionMode.TOOL:
            raise RuntimeError("unsupported_mode")
        model = self.factory(request.role, **request.options.model_dump())
        async with asyncio.timeout(request.budget.timeout_ms / 1000):
            response = await safe_ainvoke(model, messages(request), admit_provider_call=self.admit)
        usage = getattr(response, "usage_metadata", None) or {}
        return ExecutionResult(
            version=request.version,
            run_id=request.run_id,
            correlation_id=request.correlation_id,
            state="completed",
            model=model.model_name,
            text=response.content,
            usage=UsageRecord(attempts=1, input_tokens=usage.get("input_tokens"), output_tokens=usage.get("output_tokens")),
        )
