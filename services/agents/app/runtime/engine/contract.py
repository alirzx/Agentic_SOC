"""SOC-owned wire contract. Sync this file verbatim to soc_engine/contract.py."""

from enum import StrEnum
from typing import Literal, Self
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class ExecutionMode(StrEnum):
    SINGLE = "single_pass"
    STRUCTURED = "structured"
    TOOL = "bounded_tool_test"


Role = Literal["summary", "triage", "report"]


class RuntimeProfile(Record):
    mode: ExecutionMode
    role: Role
    attempts: Literal[1, 2] = 1
    tools: Literal[0, 1] = 0


PROFILES = {
    "soc-single-pass": RuntimeProfile(mode=ExecutionMode.SINGLE, role="summary"),
    "soc-structured": RuntimeProfile(mode=ExecutionMode.STRUCTURED, role="triage"),
    "soc-report": RuntimeProfile(mode=ExecutionMode.SINGLE, role="report"),
    "soc-shadow": RuntimeProfile(mode=ExecutionMode.STRUCTURED, role="triage"),
    "soc-tool-test": RuntimeProfile(mode=ExecutionMode.TOOL, role="summary", attempts=2, tools=1),
}


class ModelOptions(Record):
    temperature: float = Field(default=0.0, ge=0, le=0)
    max_tokens: int = Field(default=768, ge=1, le=768)


class ExecutionBudget(Record):
    timeout_ms: int = Field(default=30000, ge=1, le=60000)


class Message(Record):
    role: Literal["system", "user"]
    content: str = Field(min_length=1, max_length=16000)


class ExecutionRequest(Record):
    version: Literal["soc.execution.v1"] = "soc.execution.v1"
    run_id: UUID = Field(default_factory=uuid4)
    correlation_id: UUID = Field(default_factory=uuid4)
    agent: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,47}$")
    agent_version: str = Field(pattern=r"^[0-9.]{1,16}$")
    profile: str
    role: Role
    mode: ExecutionMode
    messages: tuple[Message, ...] = Field(min_length=2, max_length=3)
    options: ModelOptions = ModelOptions()
    budget: ExecutionBudget = ExecutionBudget()

    @model_validator(mode="after")
    def check_policy(self) -> Self:
        policy = PROFILES.get(self.profile)
        if not policy or (self.mode, self.role) != (policy.mode, policy.role):
            raise ValueError("unsupported profile, mode or role")
        if self.messages[-1].role != "user" or any(m.role != "system" for m in self.messages[:-1]):
            raise ValueError("expected system instructions followed by one user message")
        return self


class UsageRecord(Record):
    attempts: int = Field(ge=0, le=2)
    tool_calls: int = Field(default=0, ge=0, le=1)
    input_tokens: int | None = Field(default=None, ge=0)
    output_tokens: int | None = Field(default=None, ge=0)


class RuntimeEvent(Record):
    run_id: UUID
    correlation_id: UUID
    state: Literal["completed", "failed"]


class ExecutionResult(RuntimeEvent):
    version: Literal["soc.execution.v1"]
    model: str = Field(min_length=1, max_length=128)
    text: str = Field(max_length=16000)
    usage: UsageRecord
    error: Literal["denied", "invalid", "limit", "tool", "timeout", "provider"] | None = None

    @model_validator(mode="after")
    def check_state(self) -> Self:
        if self.state == "completed":
            if self.error or not self.text.strip() or not self.usage.attempts:
                raise ValueError("incomplete result")
        elif not self.error or self.text:
            raise ValueError("invalid failure")
        return self


class ToolDefinition(Record):
    name: Literal["test.echo"] = "test.echo"
    value: Literal["fixture"]


class ToolResult(Record):
    echo: Literal["fixture"]
