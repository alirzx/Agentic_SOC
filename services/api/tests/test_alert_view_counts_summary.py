"""Tenant-wide summary counts behind the Alerts page header cards."""

from __future__ import annotations

import uuid

import pytest
from app.services import alert_views


@pytest.mark.asyncio
async def test_summary_exposes_tenant_wide_severity_and_unresolved_counts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    built: list[alert_views.AlertQuery] = []

    def _fake_filters(q: alert_views.AlertQuery) -> list[alert_views.AlertQuery]:
        built.append(q)
        return [q]

    async def _fake_prepare(_db: object, q: alert_views.AlertQuery) -> alert_views.AlertQuery:
        return q

    async def _fake_count(_db: object, clauses: list[alert_views.AlertQuery]) -> int:
        q = clauses[0]
        if q.severities == ["critical"] and not q.statuses:
            return 7
        if q.severities == ["high"] and not q.statuses:
            return 6
        if q.statuses == ["new", "in_progress"] and not q.severities and not q.stages and not q.case:
            return 14
        if q.duplicates == "hide" and not (q.severities or q.statuses or q.stages or q.case):
            return 433
        return 1

    monkeypatch.setattr(alert_views, "build_alert_filters", _fake_filters)
    monkeypatch.setattr(alert_views, "prepare_query", _fake_prepare)
    monkeypatch.setattr(alert_views, "_count", _fake_count)

    tenant = uuid.uuid4()
    payload = await alert_views.build_view_counts(object(), tenant, None)

    summary = payload["summary"]
    assert summary["total_visible"] == 433
    assert summary["critical_total"] == 7
    assert summary["high_total"] == 6
    assert summary["unresolved"] == 14
    assert all(q.tenant_id == tenant for q in built)
    assert all(q.duplicates == "hide" for q in built if q.severities or q.statuses)
