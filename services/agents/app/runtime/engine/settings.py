"""Deployment ceilings. Operational routes require an authorized workspace."""

import os
from pathlib import Path
from uuid import UUID
from typing import Literal, Self

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .v2 import PROFILES, Role

Backend = Literal["native", "hermes"]


class RuntimeSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="AISOC_RUNTIME_", extra="forbid", frozen=True, hide_input_in_errors=True, allow_inf_nan=False
    )
    backend: Backend = "native"
    local_model: Literal["qwen3:1.7b"] | None = None
    hermes_enabled: bool = False
    operational: bool = False
    workspaces: frozenset[UUID] = frozenset()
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
        if self.operational and (
            os.getenv("AISOC_LLM_PRIVACY_REQUIRED", "").lower() not in {"true", "1", "yes", "on"} or
            not self.workspaces or self.backend != "native" or self.local_model or self.retries
            or "hermes" not in self.routes.values() or self.routes.keys() - {"auto", "summary", "copilot", "api"}
        ):
            raise ValueError("operational mode requires explicit workspaces and single-attempt routes")
        if self.local_model and (
            self.url != "http://127.0.0.1:8097"
            or self.backend != "hermes"
            or self.routes
            or os.getenv("AISOC_ENV") != "test"
            or self.output_tokens > 2048
        ):
            raise ValueError("local inference requires bounded test-only loopback Hermes routing")
        if self.memory or self.streaming or self.compression:
            raise ValueError("feature not qualified")
        if self.routes.keys() - PROFILES.keys() or any(k not in PROFILES or PROFILES[k].role != v for k, v in self.roles.items()):
            raise ValueError("unsupported workload or role")
        if "hermes" in (self.backend, *self.routes.values()) and not (self.hermes_enabled and self.key_file):
            raise ValueError("Hermes requires enablement and key file")
        return self

    def service_key(self) -> str:
        if not self.key_file or not self.key_file.is_file():
            raise ValueError("missing key")
        with self.key_file.open(encoding="ascii") as handle:
            key = handle.read(258)
        if not 32 <= len(key.strip()) <= 256 or len(key) >= 258 or not key.strip().isalnum():
            raise ValueError("invalid key")
        return key.strip()

    def select(self, profile: str) -> Backend:
        if profile not in PROFILES:
            raise ValueError("unknown workload")
        return self.routes.get(profile, self.backend)


def startup_check() -> None:
    """Check deployment configuration without granting access to any execution path."""
    from pydantic_settings import SettingsError

    try:
        config = RuntimeSettings()
        if config.hermes_enabled:
            config.service_key()
    except (SettingsError, ValueError, OSError):
        raise RuntimeError("invalid or unreadable AISOC_RUNTIME configuration") from None

    # Uvicorn need not configure a root INFO handler. Keep this dedicated channel
    # independent of HTTP debug logs and respect an explicit operator log level.
    if config.telemetry:
        import logging

        from .audit import logger

        if logger.level == logging.NOTSET:
            logger.setLevel(logging.INFO)
        if not logger.hasHandlers():
            logger.addHandler(logging.StreamHandler())
