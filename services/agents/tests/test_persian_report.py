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


def test_report_preserves_evidence_filters_and_private_ledger(monkeypatch):
    from app.investigator import report_writer_agent as writer
    from app.investigator.state import InvestigatorState

    def unavailable(*args, **kwargs):
        raise RuntimeError("offline")

    bogus = "00000000-0000-0000-0000-000000000001/00000000-0000-0000-0000-000000000002"

    async def translation(**kwargs):
        return "مورد آزمایشی " + bogus

    monkeypatch.setenv("AISOC_LEDGER_STORE_LLM_CONTENT", "0")
    monkeypatch.setenv("AISOC_LLM_PRIVACY_REQUIRED", "0")
    monkeypatch.setattr(writer, "make_chat_model", unavailable)
    monkeypatch.setattr(writer, "write_persian_soc_report", translation)
    result = asyncio.run(writer.run_report_writer(InvestigatorState(case_id="synthetic").to_dict()))
    en, fa = result["report_md"], result["report_md_fa"]
    marker = "## Evidence-to-Claim Validation"
    assert marker in en and en.split(marker)[1] == fa.split(marker)[1]
    assert bogus not in fa and "مورد آزمایشی" in fa
    entry = result["audit_log"][-1]["metadata"]
    assert entry["report_hash_fa"] and "report_preview_fa" not in entry and "report_preview" not in entry
    payloads = [step["metadata"]["payload_logged"] for step in result["audit_log"]
                if "payload_logged" in step["metadata"]]
    assert payloads == [False]
