"""Unit tests for stale-case eligibility (no DB)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from app.workers.case_auto_close import eligible_stale_cases


def test_eligible_stale_cases_closes_old_new_and_spares_fresh_active() -> None:
    now = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
    rows = [
        {
            "id": "1",
            "status": "new",
            "opened_at": now - timedelta(days=8),
            "updated_at": now - timedelta(days=8),
        },
        {
            "id": "2",
            "status": "new",
            "opened_at": now - timedelta(days=2),
            "updated_at": now - timedelta(days=1),
        },
        {
            "id": "3",
            "status": "investigating",
            "opened_at": now - timedelta(days=20),
            "updated_at": now - timedelta(days=1),  # still being worked
        },
        {
            "id": "4",
            "status": "investigating",
            "opened_at": now - timedelta(days=20),
            "updated_at": now - timedelta(days=10),
        },
        {
            "id": "5",
            "status": "closed",
            "opened_at": now - timedelta(days=30),
            "updated_at": now - timedelta(days=30),
        },
        {
            "id": "6",
            "status": "open",  # legacy ORM default / alias of new
            "opened_at": now - timedelta(days=9),
            "updated_at": now - timedelta(days=9),
        },
        {
            "id": "7",
            "status": "in_progress",
            "opened_at": now - timedelta(days=20),
            "updated_at": now - timedelta(days=8),
        },
    ]
    got = {r["id"] for r in eligible_stale_cases(rows, now=now, days=7)}
    assert got == {"1", "4", "6", "7"}


def test_recent_analyst_update_protects_new_case():
    now = datetime.now(UTC)
    row = dict(status="new", opened_at=now - timedelta(days=30), updated_at=now)
    assert not eligible_stale_cases([row], now=now, days=7)
