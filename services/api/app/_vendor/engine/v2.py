"""Authoritative protected-attempt protocol. Sync copies with scripts/check_engine_contract.py."""

from typing import Final, Literal, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

VERSION: Final = "soc.execution.v2"
Role = Literal["summary", "triage", "investigation", "recon", "report", "copilot", "nl"]


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)


class Policy(Record):
    role: Role
    output: int
    mode: Literal["structured", "text", "conversation"] = "structured"


PROFILES = {
    "summary": Policy(role="summary", output=768, mode="text"),
    "registry": Policy(role="triage", output=768),
    "auto": Policy(role="triage", output=512),
    "specialist": Policy(role="investigation", output=768),
    "identity": Policy(role="investigation", output=768),
    "cloud": Policy(role="investigation", output=768),
    "phishing": Policy(role="investigation", output=768),
    "insider": Policy(role="investigation", output=768),
    "investigation": Policy(role="investigation", output=1024),
    "planner": Policy(role="recon", output=2048),
    "assessment": Policy(role="recon", output=4096),
    "siem": Policy(role="investigation", output=900),
    "forensic": Policy(role="investigation", output=8192),
    "advisory": Policy(role="investigation", output=8192),
    "report": Policy(role="report", output=16384, mode="text"),
    "persian": Policy(role="report", output=16384, mode="text"),
    "copilot": Policy(role="copilot", output=2200, mode="conversation"),
    "contextual": Policy(role="copilot", output=2200, mode="text"),
    "nl": Policy(role="nl", output=2048, mode="text"),
    "api": Policy(role="summary", output=2048, mode="text"),
    "api_phishing": Policy(role="investigation", output=2048),
    "api_translation": Policy(role="nl", output=4096),
    "api_detection": Policy(role="nl", output=4096),
    "api_hunt": Policy(role="nl", output=4096),
    "api_nl": Policy(role="nl", output=2048),
    "api_detection_loop": Policy(role="nl", output=4096),
    "api_knowledge": Policy(role="nl", output=2048, mode="text"),
}


class Message(Record):
    role: Literal["system", "user", "assistant"]
    content: str = Field(min_length=1, max_length=131072)


class Options(Record):
    temperature: float | None = Field(default=None, ge=0, le=2)
    max_tokens: int | None = Field(default=None, ge=1, le=16384)
    reasoning_effort: Literal["low", "medium", "high"] | None = None


class Identity(Record):
    version: Literal["soc.execution.v2"]
    run_id: UUID
    turn_id: UUID
    attempt_id: UUID
    profile: str
    role: Role

    @model_validator(mode="after")
    def check_role(self) -> Self:
        if self.profile not in PROFILES or PROFILES[self.profile].role != self.role:
            raise ValueError("unsupported profile or role")
        return self


class Attempt(Identity):
    options: Options
    messages: tuple[Message, ...] = Field(min_length=3, max_length=13)
    timeout_ms: int = Field(ge=1, le=600000)
    reason: Literal["initial", "retry", "repair"] = "initial"

    @model_validator(mode="after")
    def check_request(self) -> Self:
        policy = PROFILES[self.profile]
        if self.options.max_tokens is None or self.options.max_tokens > policy.output:
            raise ValueError("missing or excessive output limit")
        if self.options.reasoning_effort is not None:
            raise ValueError("reasoning configuration not qualified")
        roles = [m.role for m in self.messages]
        if roles[:2] != ["system", "system"] or roles[-1] != "user":
            raise ValueError("protected system and user messages required")
        if roles[2:-1] and (policy.mode != "conversation" or "system" in roles[2:-1]):
            raise ValueError("unsupported conversation")
        if sum(len(m.content.encode()) for m in self.messages) > 524288:
            raise ValueError("context ceiling")
        return self


class Usage(Record):
    attempts: int | None = Field(default=None, ge=0, le=1)
    input_tokens: int | None = Field(default=None, ge=0)
    output_tokens: int | None = Field(default=None, ge=0)
    cached_tokens: int | None = Field(default=None, ge=0)
    reasoning_tokens: int | None = Field(default=None, ge=0)
    auxiliary_calls: int | None = Field(default=None, ge=0, le=0)
    tool_calls: int | None = Field(default=None, ge=0, le=0)

    @model_validator(mode="after")
    def check_subtotals(self) -> Self:
        for part, total in ((self.cached_tokens, self.input_tokens), (self.reasoning_tokens, self.output_tokens)):
            if part is not None and total is not None and part > total:
                raise ValueError("invalid usage")
        return self


class Result(Identity):
    state: Literal["completed", "failed"]
    text: str = Field(max_length=65536)
    error: Literal["provider", "denied", "invalid", "limit"] | None = None
    usage: Usage

    @model_validator(mode="after")
    def check_result(self) -> Self:
        if self.state == "completed":
            if (
                self.error
                or not self.text.strip()
                or self.usage.attempts != 1
                or self.usage.auxiliary_calls != 0
                or self.usage.tool_calls != 0
            ):
                raise ValueError("invalid completion")
        elif not self.error or self.text:
            raise ValueError("invalid failure")
        return self


class Observation(Record):
    """Fixed read-only fixture. SOC keeps the evidence and temporal fields."""

    run_id: UUID
    tool: Literal["test.lookup_fixture"]
    evidence_id: Literal["fixture-1"]
    observed_at: Literal["2025-01-02T03:04:05Z"]
    status: Literal["observed", "missing"]
