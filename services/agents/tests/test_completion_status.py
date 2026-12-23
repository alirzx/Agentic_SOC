from types import SimpleNamespace
import pytest
from app.investigator.report_writer_agent import _finish
from app.investigator.state import InvestigatorState, StepKind
from app.investigator.structured import assessment


@pytest.mark.parametrize("text", ["", "malformed", "{}", '{"summary":""}', '{"summary":"x","iocs":{}}'])
def test_bad_assessment(text):
    with pytest.raises(ValueError):
        assessment(SimpleNamespace(), text, ("iocs",))


def test_completion_requires_evidence_and_successful_stages():
    state = InvestigatorState(case_id="synthetic", tenant_id="synthetic", alert_summary="test", report_md="EN", report_md_fa="FA")
    _finish(state, False)
    assert state.status == "completed" and not state.error
    _finish(state, True)
    assert state.status == "failed" and state.error == "incomplete_evidence"
    state.status, state.error = "running", None
    state.log(StepKind.ERROR, "ReportWriterAgent", "persian_fallback")
    _finish(state, False)
    assert state.status == "failed" and state.error == "degraded_investigation"


@pytest.mark.asyncio
async def test_production_copilot_no_key(monkeypatch):
    from app.api.copilot import HTTPException, _get_openai_reply

    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("AISOC_ENV", "production")
    with pytest.raises(HTTPException) as err:
        await _get_openai_reply({}, "synthetic")
    assert err.value.status_code == 503
