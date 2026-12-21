"""Heuristic triage must tolerate vendor ``risk_score`` values that are null or strings."""

from __future__ import annotations

import sys
from pathlib import Path
from uuid import uuid4

import pytest

_AGENTS_ROOT = Path(__file__).resolve().parents[1]
if str(_AGENTS_ROOT) not in sys.path:
    sys.path.insert(0, str(_AGENTS_ROOT))

from app.agents.triage_agent import run_triage  # noqa: E402
from app.models.state import AgentStatus, InvestigationState  # noqa: E402


def _state(risk_score: object) -> InvestigationState:
    return InvestigationState(
        incident_id=uuid4(),
        tenant_id=uuid4(),
        alert_summary="ESCU - Malicious PowerShell Process - Encoded Command - Rule",
        raw_alert={"risk_score": risk_score, "hostname": "ws-01"},
        status=AgentStatus.PENDING,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("risk_score", [None, "", "not-a-number", "0.4", 0.4])
async def test_run_triage_tolerates_vendor_risk_score(risk_score: object) -> None:
    state = await run_triage(_state(risk_score))

    assert state.verdict
    assert 0.0 <= state.confidence <= 1.0
    assert any(f.startswith("Triage severity:") for f in state.findings)
