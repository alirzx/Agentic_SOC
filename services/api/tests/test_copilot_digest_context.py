"""Unit tests for Copilot report-intent detection + LLM digest shaping."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from app.services.copilot_digest_context import (
    detect_investigation_themes,
    detect_report_kind,
    digest_for_llm,
    requested_window_days,
)
from app.services.executive_digest import (
    AlertSummary,
    AutomationSummary,
    CaseSummary,
    DigestPeriod,
    DigestRecommendation,
    ExecutiveDigest,
    HighRiskAlertHighlight,
    MttSummary,
    SeveritySplit,
)


def test_detect_report_kind_daily_weekly_management() -> None:
    assert detect_report_kind("Draft today’s daily SOC brief") == "daily"
    assert detect_report_kind("Summarize critical alerts in the last 24h") == "daily"
    assert detect_report_kind("Prepare this week’s executive digest") == "management"
    assert detect_report_kind("Weekly security summary for the SOC") == "weekly"
    assert (
        detect_report_kind(
            "Write a management-ready security status report for leadership"
        )
        == "management"
    )
    assert detect_report_kind("یک ریپورت از کارکرد soc ماه گذشته بهم بده") == "monthly"
    assert detect_report_kind("گزارش عملکرد ماهانه SOC") == "monthly"
    assert detect_report_kind("Explain MITRE T1078") is None
    assert (
        detect_report_kind(
            "یه گزارش می‌خوام از 2 ماه اخیر جهت شناسایی حملات shell و webshell"
        )
        == "management"
    )


def test_requested_window_days_reads_explicit_lookback() -> None:
    assert requested_window_days("گزارش از 2 ماه اخیر") == 60
    assert requested_window_days("گزارش دو ماهه وب‌شل و RCE") == 60
    assert requested_window_days("last 14 days") == 14
    assert requested_window_days("ماه گذشته") is None
    assert requested_window_days("گزارش یک هفته اخیر") == 7


def test_detect_investigation_themes_from_attack_request() -> None:
    themes = detect_investigation_themes(
        "گزارش دو ماه اخیر برای shell، وب‌شل، RCE و PowerShell و php"
    )
    assert themes[:4] == ["webshell", "rce", "powershell", "php"]
    assert "shell" in themes
    assert detect_investigation_themes("weekly executive digest") == []


def test_digest_for_llm_is_compact() -> None:
    digest = ExecutiveDigest(
        tenant_id=uuid.uuid4(),
        period=DigestPeriod(
            start=datetime(2026, 12, 1, tzinfo=UTC),
            end=datetime(2026, 12, 8, tzinfo=UTC),
            label="Dec 1 – 8, 2026",
        ),
        headline="Quiet week with one high-priority case",
        alerts=AlertSummary(
            total=12,
            new=10,
            resolved=7,
            open_at_period_end=5,
            severity=SeveritySplit(critical=1, high=2, medium=4, low=5),
        ),
        cases=CaseSummary(
            opened=3, closed=2, open_at_period_end=1, sla_breached=0
        ),
        mtt=MttSummary(mttd_hours=1.2, mttr_hours=4.5, mttc_hours=None),
        high_risk_alerts=[
            HighRiskAlertHighlight(
                alert_id="a1",
                title="Suspicious VPN login",
                severity="high",
                ai_score=0.91,
                mitre_tactics=["Initial Access"],
                event_time=datetime(2026, 12, 7, tzinfo=UTC),
            )
        ],
        automation=AutomationSummary(
            total_decisions=9, auto_executed=4, escalated=2, review_pending=3
        ),
        recommendations=[
            DigestRecommendation(
                severity="warning",
                title="Review VPN MFA",
                body="Spike in unusual geo logins.",
            )
        ],
    )
    compact = digest_for_llm(digest)
    assert compact["headline"].startswith("Quiet week")
    assert compact["alerts"]["total"] == 12
    assert compact["ui"]["digest_page"] == "/reports/digest"
    assert compact["high_risk_alerts"][0]["title"] == "Suspicious VPN login"
