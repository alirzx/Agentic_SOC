"""Browser-visible investigation activity. No raw arguments, prompts or tool results."""
from datetime import datetime
from typing import Literal
from pydantic import BaseModel, Field, ConfigDict


class InvestigationActivity(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: Literal[1] = 1
    sequence: int = Field(ge=1)
    timestamp: datetime
    stage: Literal["recon", "siem_investigate", "forensic", "responder", "report"]
    event_type: Literal["stage_started", "stage_completed", "stage_failed", "preflight_started", "preflight_completed",
                        "planner_started", "planner_completed", "tool_started", "tool_completed", "tool_failed",
                        "tool_skipped", "recon_stopped"]
    operation: Literal["resolve_entity", "get_entity_context", "search_history", "get_timeline", "get_neighbors"] | None = None
    duration_ms: int | None = Field(default=None, ge=0)
