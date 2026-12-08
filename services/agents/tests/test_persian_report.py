"""Unit tests for Persian SOC report fallback (no LLM)."""

from __future__ import annotations

from app.investigator.persian_report import _fallback_persian


def test_fallback_persian_includes_case_header_and_english_snippet() -> None:
    md = _fallback_persian("971d9d85-0e26-4e59-b2b9-abdcd22456ab", "# Incident Report\n\nFacts here.")
    assert md.startswith("# گزارش رخداد امنیتی SOC")
    assert "971d9d85-0e26-4e59-b2b9-abdcd22456ab" in md
    assert "شناسه پرونده" in md
    assert "Facts here." in md
