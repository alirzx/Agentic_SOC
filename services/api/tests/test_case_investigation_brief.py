"""Unit tests for case investigation brief outcome + builder."""

from __future__ import annotations

from uuid import uuid4

from app.services.case_investigation_brief import (
    BriefAlertRow,
    BriefCaseRow,
    BriefInputs,
    build_brief_from_rows,
    derive_case_outcome,
    render_case_report_markdown,
)


def test_derive_outcome_incident_from_tp():
    outcome, rationale = derive_case_outcome(
        dispositions=["true_positive", "needs_review"],
        case_status="investigating",
    )
    assert outcome == "incident"
    assert "true_positive" in rationale


def test_derive_outcome_false_positive():
    outcome, _ = derive_case_outcome(
        dispositions=["false_positive", "benign"],
        case_status="resolved",
    )
    assert outcome == "false_positive"


def test_derive_outcome_needs_review():
    outcome, _ = derive_case_outcome(
        dispositions=["needs_review", "needs_review"],
        case_status="new",
    )
    assert outcome == "needs_review"


def test_empty_case_is_not_an_incident_just_because_it_is_reportable():
    outcome, rationale = derive_case_outcome(
        dispositions=[],
        case_status="new",
        tags={"reportable": True, "needs_review": True},
    )
    assert outcome == "needs_review"
    assert "No linked alert" in rationale


def test_report_prefers_triage_rationale_over_provisional_risk():
    alert_id = uuid4()
    brief = build_brief_from_rows(
        BriefInputs(
            case=BriefCaseRow(
                id=uuid4(),
                case_number="INC-9",
                title="Failed remote authentication on eccairs",
                description=None,
                severity="medium",
                status="new",
                tags={},
                mitre_techniques=[],
                evidence_chain=[],
                alert_ids=[str(alert_id)],
            ),
            alerts=[
                BriefAlertRow(
                    id=alert_id,
                    title="ESCU - Windows Multiple Users Remotely Failed To Authenticate From Host - Rule",
                    severity="medium",
                    disposition="true_positive",
                    funnel_stage="triaged",
                    ai_summary="Unified risk (provisional): score=15 band=LOW priority=P4 urgency=routine",
                    narrative="LLM auto-triage verdict: true_positive · Rationale: repeated failed remote logons from one source.",
                    confidence=80,
                    mitre_techniques=["T1110"],
                )
            ],
        )
    )
    assert brief.evidence
    assert "repeated failed remote logons" in brief.evidence[0].text
    assert "Unified risk" not in brief.evidence[0].text
    md = render_case_report_markdown(brief)
    assert "## Assessment" in md
    assert "Failed To Authenticate" in md


def test_build_brief_includes_alerts_evidence_and_actions():
    case_id = uuid4()
    alert_id = uuid4()
    inputs = BriefInputs(
        case=BriefCaseRow(
            id=case_id,
            case_number="INC-42",
            title="Password spray cluster",
            description="Auto-promoted",
            severity="high",
            status="investigating",
            tags={"reportable": True},
            mitre_techniques=["T1110"],
            evidence_chain=[{"kind": "ioc", "summary": "Source IP 203.0.113.9 sprayed accounts"}],
            alert_ids=[str(alert_id)],
        ),
        alerts=[
            BriefAlertRow(
                id=alert_id,
                title="ESCU - Detect Password Spray",
                severity="high",
                disposition="true_positive",
                funnel_stage="ready_for_jira",
                ai_summary="Multiple failed logins from one source — likely spray.",
                narrative=None,
                confidence=88,
                mitre_techniques=["T1110"],
            )
        ],
        task_titles=["SPL: pivot src ↔ dest"],
        investigation_notes=["Auto-created by Agentic SOC funnel."],
        entity_rollup=[
            {
                "entity_type": "domain",
                "normalized_value": "tracker.dler.org",
                "display_value": "tracker.dler.org",
                "alert_count": 15,
                "observation_count": 3,
                "source": "correlation_observations",
                "alert_ids": [str(alert_id)],
                "observation_keys": ["network_flow|tracker.dler.org"],
                "dns_provenance": [
                    {
                        "observation_key": "network_flow|tracker.dler.org",
                        "search_windows": [
                            {
                                "earliest": "2026-12-04T12:50:00+03:30",
                                "latest": "2026-12-04T13:50:00+03:30",
                                "alert_ids": [str(alert_id)],
                            }
                        ],
                    }
                ],
            }
        ],
        has_external_ref=False,
    )
    brief = build_brief_from_rows(inputs)
    assert brief.outcome == "incident"
    assert brief.outcome_label == "Likely incident"
    assert brief.ready_for_jira is True
    assert len(brief.alerts) == 1
    assert brief.alerts[0].disposition == "true_positive"
    assert any(e.kind == "ioc" for e in brief.evidence)
    assert any(a.kind == "triage" for a in brief.what_we_did)
    assert any(a.kind == "task" for a in brief.what_we_did)
    assert "Jira" in (brief.next_step or "")
    md = render_case_report_markdown(brief)
    assert md.startswith("# Case Report — Password spray cluster")
    assert "Likely incident" in md
    assert "ESCU - Detect Password Spray" in md
    assert "Source IP 203.0.113.9" in md
    assert "## Next step" in md
    assert "## Entity / Domain rollup" in md
    assert "tracker.dler.org" in md
    assert "DNS provenance" in md
    assert "1 direct alert(s)" in md


def test_brief_prefers_alert_explanation_for_report_and_next_steps():
    case_id = uuid4()
    alert_id = uuid4()
    explanation = (
        "## What this alert means\n\n"
        "This is a Splunk ESCU detection-rule hit, not a confirmed compromise.\n\n"
        "## Suggested next steps\n\n"
        "- Pivot on the querying host\n"
        "- Check EDR process tree\n"
    )
    inputs = BriefInputs(
        case=BriefCaseRow(
            id=case_id,
            case_number="INC-99",
            title="DNS sinkhole hit",
            description=None,
            severity="medium",
            status="investigating",
            tags={},
            mitre_techniques=[],
            evidence_chain=[],
            alert_ids=[str(alert_id)],
        ),
        alerts=[
            BriefAlertRow(
                id=alert_id,
                title="ESCU - DNS Query to Sinkhole",
                severity="medium",
                disposition=None,
                funnel_stage="new",
                ai_summary="Short legacy summary",
                narrative=None,
                confidence=55,
                mitre_techniques=[],
                explanation_markdown=explanation,
                explanation_meaning=(
                    "This is a Splunk ESCU detection-rule hit, not a confirmed compromise."
                ),
                suggested_next_steps=[
                    "Pivot on the querying host",
                    "Check EDR process tree",
                ],
            )
        ],
    )
    brief = build_brief_from_rows(inputs)
    assert brief.alert_explanation and "What this alert means" in brief.alert_explanation
    assert "Pivot on the querying host" in (brief.next_step or "")
    assert brief.alerts[0].summary and "Splunk ESCU" in brief.alerts[0].summary
    md = render_case_report_markdown(brief)
    assert "## Alert explanation" in md
    assert "not a confirmed compromise" in md
    assert "Suggested next steps" in md
