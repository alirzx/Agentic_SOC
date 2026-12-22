"""Unit tests for agentic funnel backfill classification + stage derive."""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

from app.services.agentic_funnel import classify_backfill, derive_funnel_stage
from app.services.funnel_stages import passes_jira_gate


def test_backfill_source_has_no_auto_dedupe_dependency():
    source = (
        Path(__file__).resolve().parents[1]
        / "app"
        / "services"
        / "agentic_funnel.py"
    ).read_text(encoding="utf-8")

    assert "dedupe_exact" not in source
    assert "_AUTO_DEDUPE_INTERVAL_S" not in source
    assert "_last_auto_dedupe_monotonic" not in source


def test_existing_disposition_wins():
    assert classify_backfill({"disposition": "false_positive", "title": "Password Spray", "severity": "high"}) == "false_positive"


def test_attack_title_is_true_positive():
    assert classify_backfill({"title": "Detect Password Spray Attempts", "severity": "medium"}) == "true_positive"
    assert classify_backfill({"title": "Credential dumping", "severity": "low"}) == "true_positive"


def test_noisy_low_is_fp():
    assert classify_backfill({"title": "Network - Unapproved Port Activity Detected - Rule", "severity": "low"}) == "false_positive"


def test_high_severity_alone_needs_review():
    assert classify_backfill({"title": "Something odd", "severity": "critical"}) == "needs_review"


def test_powershell_high_without_attack_hint_needs_review():
    assert (
        classify_backfill(
            {
                "title": "Soorin-Endpoint-Powershell Invoke Command",
                "severity": "high",
            }
        )
        == "needs_review"
    )


def test_risk_threshold_is_needs_review():
    assert (
        classify_backfill(
            {
                "title": "Risk - 24 Hour Risk Threshold Exceeded",
                "severity": "high",
            }
        )
        == "needs_review"
    )


def test_backfill_tp_is_jira_eligible_only_with_evidence_bar():
    disp = classify_backfill({"title": "Detect Password Spray Attempts", "severity": "medium"})
    # Medium heuristic TP alone must NOT flood Jira.
    assert not passes_jira_gate(disposition=disp, severity="medium", confidence=0.4)
    # High severity alone also must NOT pass the evidence bar.
    assert not passes_jira_gate(disposition=disp, severity="high", confidence=0.4)
    assert passes_jira_gate(
        disposition=disp,
        severity="high",
        confidence=0.8,
        rule_name="Detect Password Spray Attempts",
        mitre_techniques=["T1110"],
    )


def test_backfill_fp_is_not_jira_eligible():
    disp = classify_backfill(
        {"title": "Network - Unapproved Port Activity Detected - Rule", "severity": "low"}
    )
    assert not passes_jira_gate(disposition=disp, severity="low")


def test_derive_funnel_stage_legacy_paths():
    assert derive_funnel_stage({"disposition": "false_positive"}) == "suppressed"
    case_id = uuid4()
    assert derive_funnel_stage({"case_id": case_id, "disposition": "false_positive"}) == "suppressed"
    assert derive_funnel_stage({"case_id": case_id, "tags": ["false_positive"]}) == "suppressed"
    assert derive_funnel_stage({"case_id": case_id, "tags": {"false_positive": True}}) == "suppressed"
    assert derive_funnel_stage({"disposition": "true_positive"}) == "triaged"
    assert derive_funnel_stage({"disposition": None, "status": "investigating"}) == "investigating"
    case_id = uuid4()
    assert derive_funnel_stage({"case_id": case_id, "disposition": "needs_review"}) == "cased"
    # Medium TP + case without evidence bar → cased (not Ready for Jira).
    assert (
        derive_funnel_stage(
            {"case_id": case_id, "disposition": "true_positive", "severity": "medium"},
            has_external_ref=False,
        )
        == "cased"
    )
    assert (
        derive_funnel_stage(
            {
                "case_id": case_id,
                "disposition": "true_positive",
                "severity": "high",
            },
            has_external_ref=False,
        )
        == "cased"
    )
    assert (
        derive_funnel_stage(
            {
                "case_id": case_id,
                "disposition": "true_positive",
                "severity": "high",
                "confidence": 0.85,
                "rule_name": "ESCU - Access LSASS",
                "mitre_techniques": ["T1003"],
            },
            has_external_ref=False,
        )
        == "ready_for_jira"
    )
    assert (
        derive_funnel_stage(
            {"case_id": case_id, "disposition": "true_positive"},
            has_external_ref=True,
        )
        == "jira_pushed"
    )
    assert derive_funnel_stage({}) == "ingested"
