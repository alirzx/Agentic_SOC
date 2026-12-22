from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

import pytest
from app.services.case_merge.anchors import alert_host, select_anchors
from app.services.case_merge.errors import CaseOperationError
from app.services.case_merge.store import canonical_alert_rows
from app.services.case_merge.validation import validate_split_groups


def test_split_rejects_empty_group_overlap_and_empty_parent():
    with pytest.raises(CaseOperationError) as empty:
        validate_split_groups(parent_ids=["a", "b"], groups=[[]])
    assert empty.value.code == "empty_group"

    with pytest.raises(CaseOperationError) as overlap:
        validate_split_groups(
            parent_ids=["a", "b", "c"],
            groups=[["a", "b"], ["b", "c"]],
        )
    assert overlap.value.code == "overlapping_groups"

    with pytest.raises(CaseOperationError) as all_selected:
        validate_split_groups(parent_ids=["a", "b"], groups=[["a", "b"]])
    assert all_selected.value.code == "parent_would_be_empty"


def test_split_requires_singleton_opt_in_and_rejects_foreign_alerts():
    with pytest.raises(CaseOperationError) as singleton:
        validate_split_groups(parent_ids=["a", "b", "c"], groups=[["a"]])
    assert singleton.value.code == "singleton_group"
    assert validate_split_groups(
        parent_ids=["a", "b", "c"],
        groups=[["a"]],
        allow_singleton=True,
    ) == [["a"]]

    with pytest.raises(CaseOperationError) as foreign:
        validate_split_groups(
            parent_ids=["a", "b", "c"],
            groups=[["a", "outside"]],
            allow_singleton=True,
        )
    assert foreign.value.code == "alert_not_in_case"


def _alert(alert_id: str, rule: str, host: str, day: str, *, severity: str = "high") -> dict:
    return {
        "id": alert_id,
        "rule_name": rule,
        "severity": severity,
        "event_time": datetime.fromisoformat(f"{day}T10:00:00+00:00"),
        "occurrence_count": 1,
        "llm_payload": {"alert_fields": {"host": host}},
    }


def test_anchor_policy_selects_one_representative_per_rule_host_day():
    rows = [_alert(f"a{index}", "WMI", "DC1", "2026-12-05") for index in range(100)]
    anchors = select_anchors(rows, {"WMI": 100})
    assert len(anchors) == 1
    assert anchors[0]["cluster_size"] == 100
    assert anchors[0]["host"] == "dc1"


def test_anchor_policy_prioritizes_the_rarest_rule():
    rows = [
        _alert("common", "COMMON", "dc1", "2026-12-05"),
        _alert("rare", "RARE", "dc1", "2026-12-05"),
    ]
    anchors = select_anchors(rows, {"COMMON": 500, "RARE": 2}, cap=1)
    assert anchors[0]["rule_name"] == "RARE"


def test_host_falls_back_without_payload_identity():
    row = {
        "id": "a",
        "rule_name": "R",
        "event_time": datetime.now(UTC),
        "llm_payload": {"alert_fields": {}},
    }
    assert alert_host(row) == "(nohost)"


@pytest.mark.asyncio
async def test_canonical_alert_query_interpolates_row_lock():
    class EmptyResult:
        def mappings(self):
            return self

        def all(self):
            return []

    class CaptureDb:
        sql = ""

        async def execute(self, clause):
            self.sql = str(clause)
            return EmptyResult()

    db = CaptureDb()
    await canonical_alert_rows(
        db,
        UUID("00000000-0000-0000-0000-000000000001"),
        UUID("00000000-0000-0000-0000-000000000002"),
        lock=True,
    )
    assert "FOR UPDATE OF a" in db.sql
    assert "{lock_sql}" not in db.sql
