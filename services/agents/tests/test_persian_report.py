"""Unit tests for Persian SOC report fallback (no LLM)."""

from __future__ import annotations

import asyncio

from app.investigator.persian_report import _fallback_persian, write_persian_soc_report


def test_fallback_persian_includes_case_header_and_english_snippet() -> None:
    md = _fallback_persian("971d9d85-0e26-4e59-b2b9-abdcd22456ab", "# Incident Report\n\nFacts here.")
    assert md.startswith("# گزارش رخداد امنیتی SOC")
    assert "971d9d85-0e26-4e59-b2b9-abdcd22456ab" in md
    assert "شناسه پرونده" in md
    assert "Facts here." in md


def test_write_persian_soc_report_tolerates_none_token_cap(monkeypatch) -> None:
    """Regression: report_output_tokens=None must not crash max()."""

    class _Settings:
        report_output_tokens = None

    monkeypatch.setattr(
        "app.investigator.persian_report.investigation_settings",
        lambda: _Settings(),
    )

    def _boom(*_a, **_k):
        raise RuntimeError("llm unavailable")

    monkeypatch.setattr("app.investigator.persian_report.make_chat_model", _boom)
    md = asyncio.run(
        write_persian_soc_report(
            case_id="case-1",
            english_md="# Incident Report\nbody",
            context="",
        )
    )
    assert "گزارش رخداد امنیتی SOC" in md
    assert "case-1" in md
