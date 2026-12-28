"""Validated operational limits for the Investigator and its result delivery."""

from functools import lru_cache

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class InvestigationSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AISOC_INVESTIGATION_", env_ignore_empty=True)

    workflow_tokens: int | None = Field(None, ge=16000, le=500000)
    workflow_calls: int = Field(14, ge=6, le=50)
    finalization_tokens: int = Field(12000, ge=2048, le=50000)
    deadline_seconds: float = Field(900, ge=30, le=1800)
    recon_seconds: float = Field(420, ge=5, le=900)
    siem_seconds: float = Field(300, ge=5, le=600)
    forensic_seconds: float = Field(240, ge=5, le=600)
    responder_seconds: float = Field(240, ge=5, le=600)
    report_writer_seconds: float = Field(240, ge=5, le=600)
    forensic_output_tokens: int | None = Field(None, ge=128, le=8192)
    responder_output_tokens: int | None = Field(None, ge=128, le=8192)
    report_output_tokens: int | None = Field(None, ge=128, le=16384)
    run_ttl_seconds: int = Field(86400, ge=1800, le=604800)
    realtime_timeout_seconds: float = Field(2, gt=0, le=15)
    redis_timeout_seconds: float = Field(2, gt=0, le=15)
    concurrent_runs_per_workspace: int = Field(4, ge=1, le=32)

    @model_validator(mode="after")
    def validate_run_ttl(self):
        if self.workflow_tokens and self.finalization_tokens >= self.workflow_tokens:
            raise ValueError("finalization reserve must leave room for investigation")
        if self.run_ttl_seconds <= self.deadline_seconds:
            raise ValueError("Run TTL must exceed the investigation deadline")
        return self


class ChatTransportSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AISOC_LLM_", env_ignore_empty=True)

    connect_timeout_seconds: float = Field(5, gt=0, le=60)
    read_timeout_seconds: float = Field(240, gt=0, le=600)
    write_timeout_seconds: float = Field(30, gt=0, le=180)
    pool_timeout_seconds: float = Field(5, gt=0, le=60)
    max_retries: int = Field(2, ge=0, le=4)


@lru_cache(maxsize=1)
def investigation_settings() -> InvestigationSettings:
    return InvestigationSettings()


@lru_cache(maxsize=1)
def chat_transport_settings() -> ChatTransportSettings:
    return ChatTransportSettings()
