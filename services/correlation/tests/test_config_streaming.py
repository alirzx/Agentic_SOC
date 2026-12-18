import pytest
from pydantic import ValidationError

from app.core.config import Settings


def test_streaming_defaults_are_safe_and_bounded(monkeypatch):
    for name in (
        "AISOC_CORRELATION_STREAMING_MODE",
        "AISOC_CORRELATION_ACTIVE_CASE_MAX_CANDIDATES",
        "AISOC_CORRELATION_REASSESSMENT_MAX_ALERTS",
        "AISOC_CORRELATION_TRIAGE_GRACE_SECONDS",
    ):
        monkeypatch.delenv(name, raising=False)

    config = Settings(_env_file=None)

    assert config.streaming_correlation_mode == "enforce"
    assert config.active_case_max_candidates == 32
    assert config.active_case_max_anchors == 24
    assert config.attach_threshold >= config.theta
    assert config.reassessment_max_alerts_per_cycle == 100
    assert config.reassessment_max_historical_candidates == 500
    assert config.busy_poll_interval_seconds == 5.0
    assert config.db_pool_min == 1
    assert config.db_pool_max == 4
    assert config.db_acquire_timeout_seconds == 120.0
    assert config.triage_grace_seconds == 1800
    assert config.runtime_case_config()["streaming_mode"] == "enforce"
    assert config.runtime_case_config()["triage_grace_seconds"] == 1800


def test_triage_grace_rejects_negative_values(monkeypatch):
    monkeypatch.setenv("AISOC_CORRELATION_TRIAGE_GRACE_SECONDS", "-1")

    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_reassessment_claim_call_passes_triage_grace():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    engine = (root / "app/services/engine.py").read_text(encoding="utf-8")

    start = engine.index("queued = await claim_reassessments(")
    block = engine[start : start + 350]
    assert "triage_grace_seconds=settings.triage_grace_seconds" in block


def test_reassessment_signatures_have_backward_compatible_grace_default():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    source = (root / "app/services/reassessment_queue.py").read_text(encoding="utf-8")

    assert "triage_grace_seconds: int = 1800" in source


def test_safe_db_uses_configured_acquire_timeout():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    source = (root / "app/safe_db.py").read_text(encoding="utf-8")

    assert "settings.db_acquire_timeout_seconds" in source
    assert "AISOC_CORRELATION_DB_ACQUIRE_TIMEOUT_SECONDS" not in source


def test_triage_grace_query_paths_are_wired():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    engine = (root / "app/services/engine.py").read_text(encoding="utf-8")
    worker = (root / "app/worker.py").read_text(encoding="utf-8")

    assert "settings.triage_grace_seconds" in engine
    assert "triage_grace_seconds" in engine
    assert "make_interval(secs => $6)" in engine
    assert "settings.triage_grace_seconds" in worker


def test_streaming_off_mode_is_rejected(monkeypatch):
    monkeypatch.setenv("AISOC_CORRELATION_STREAMING_MODE", "off")

    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_streaming_environment_overrides(monkeypatch):
    monkeypatch.setenv("AISOC_CORRELATION_STREAMING_MODE", "shadow")
    monkeypatch.setenv("AISOC_CORRELATION_ACTIVE_CASE_MAX_CANDIDATES", "12")
    monkeypatch.setenv("AISOC_CORRELATION_REASSESSMENT_MAX_ALERTS", "25")
    monkeypatch.setenv("AISOC_CORRELATION_BUSY_POLL_SECONDS", "3")
    monkeypatch.setenv("AISOC_CORRELATION_TRIAGE_GRACE_SECONDS", "900")
    monkeypatch.setenv("AISOC_CORRELATION_DB_POOL_MIN", "4")
    monkeypatch.setenv("AISOC_CORRELATION_DB_POOL_MAX", "30")
    monkeypatch.setenv("AISOC_CORRELATION_DB_ACQUIRE_TIMEOUT_SECONDS", "180")

    config = Settings(_env_file=None)

    assert config.streaming_correlation_mode == "shadow"
    assert config.active_case_max_candidates == 12
    assert config.reassessment_max_alerts_per_cycle == 25
    assert config.busy_poll_interval_seconds == 3.0
    assert config.triage_grace_seconds == 900
    assert config.db_pool_min == 4
    assert config.db_pool_max == 30
    assert config.db_acquire_timeout_seconds == 180.0
