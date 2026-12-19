"""Deployment ceilings. No configuration alone authorizes a remote attempt."""

from pathlib import Path
from typing import Literal, Self

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .v2 import PROFILES, Role

Backend = Literal["native", "hermes"]


class RuntimeSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AISOC_RUNTIME_", extra="forbid", frozen=True)
    backend: Backend = "native"
    hermes_enabled: bool = False
    routes: dict[str, Backend] = Field(default_factory=dict)
    roles: dict[str, Role] = Field(default_factory=dict)
    url: Literal["http://127.0.0.1:8097", "http://agent-engine:8097"] = "http://127.0.0.1:8097"
    key_file: Path | None = None
    pool: int = Field(default=2, ge=1, le=32)
    connect_seconds: float = Field(default=2, gt=0, le=30)
    timeout_seconds: float = Field(default=240, gt=0, le=600)
    context_bytes: int = Field(default=524288, ge=1, le=524288)
    output_tokens: int = Field(default=16384, ge=1, le=16384)
    iterations: int = Field(default=20, ge=1, le=20)
    attempts: int = Field(default=21, ge=1, le=21)
    retries: int = Field(default=0, ge=0, le=2)
    tool_calls: int = Field(default=1, ge=0, le=1)
    reasoning: Literal["off"] = "off"
    memory: bool = False
    compression: bool = False
    streaming: bool = False
    retention_seconds: int = Field(default=0, ge=0, le=0)
    telemetry: bool = True

    @model_validator(mode="after")
    def policy(self) -> Self:
        if self.memory or self.streaming or self.compression:
            raise ValueError("feature not qualified")
        if self.routes.keys() - PROFILES.keys() or any(k not in PROFILES or PROFILES[k].role != v for k, v in self.roles.items()):
            raise ValueError("unsupported workload or role")
        if "hermes" in (self.backend, *self.routes.values()) and not (self.hermes_enabled and self.key_file):
            raise ValueError("Hermes requires enablement and key file")
        return self

    def select(self, profile: str) -> Backend:
        if profile not in PROFILES:
            raise ValueError("unknown workload")
        return self.routes.get(profile, self.backend)
