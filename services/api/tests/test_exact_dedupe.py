"""Unit tests for exact alert/case dedupe helpers."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from app.services.exact_dedupe import (
    _mark_alerts_deduplicated,
    _resolve_canonical_root_from_map,
    alert_display_key,
    case_content_key,
    merge_alert_entities,
    normalize_case_description,
    pick_canonical_alert,
    pick_canonical_case,
    should_delete_fragmented_case,
)


def test_two_canonical_members_plus_suppressed_member_does_not_delete_case():
    assert should_delete_fragmented_case(2) is False


def test_exact_dedupe_loser_ids_are_deduplicated_before_chunking():
    source = (
        Path(__file__).resolve().parents[1]
        / "app"
        / "services"
        / "exact_dedupe.py"
    ).read_text(encoding="utf-8")

    assert "dict.fromkeys" in source
    assert "loser_ids = list(dict.fromkeys" in source


def test_migration_124_owns_final_case_observation_trigger_guards():
    migrations = Path(__file__).resolve().parents[1] / "migrations"
    migration_124 = migrations / "124_case_entity_projection.sql"

    assert migration_124.exists()
    sql = migration_124.read_text(encoding="utf-8")
    assert "JOIN aisoc_cases c" in sql
    assert "DELETE FROM case_observation_members" in sql
    assert "SELECT DISTINCT" in sql
    assert "case_entity_rebuild_queue" in sql


def test_fragmented_case_floor_never_deletes_a_case():
    assert should_delete_fragmented_case(0) is False
    assert should_delete_fragmented_case(1) is False
    assert should_delete_fragmented_case(2) is False


def test_exact_dedupe_source_writes_both_witness_tag_forms():
    source = (
        Path(__file__).resolve().parents[1]
        / "app"
        / "services"
        / "exact_dedupe.py"
    ).read_text(encoding="utf-8")

    assert "deduplicated_into:" in source
    assert "canonical_alert:" in source


def test_exact_dedupe_source_never_merges_groups_by_hash():
    source = (
        Path(__file__).resolve().parents[1]
        / "app"
        / "services"
        / "exact_dedupe.py"
    ).read_text(encoding="utf-8")

    assert "hash_to_key" not in source
    assert "merge_into" not in source


def test_resolve_canonical_root_flattens_a_b_c():
    alert_a = uuid4()
    alert_b = uuid4()
    alert_c = uuid4()

    root, nested_relinked, dangling = _resolve_canonical_root_from_map(
        alert_a,
        {
            alert_a: alert_b,
            alert_b: alert_c,
            alert_c: None,
        },
    )

    assert root == alert_c
    assert nested_relinked == 2
    assert dangling == 0


def test_resolve_canonical_root_reports_dangling_pointer():
    alert_a = uuid4()
    missing = uuid4()

    root, nested_relinked, dangling = _resolve_canonical_root_from_map(
        alert_a,
        {alert_a: missing},
    )

    assert root is None
    assert nested_relinked == 0
    assert dangling == 1


def test_resolve_canonical_root_rejects_cycle():
    alert_a = uuid4()
    alert_b = uuid4()

    try:
        _resolve_canonical_root_from_map(
            alert_a,
            {alert_a: alert_b, alert_b: alert_a},
        )
    except RuntimeError as exc:
        assert "cycle" in str(exc)
    else:
        raise AssertionError("canonical pointer cycle was not rejected")


def test_agentic_case_key_ignores_primary_alert_uuid():
    a = case_content_key(
        title="ESCU - Access LSASS Memory for Dump Creation - Rule",
        severity="medium",
        description=(
            "Auto-created by Agentic SOC 24h funnel backfill.\n"
            "Disposition: true_positive\n"
            "Primary alert: 4db4a359-0e99-543f-b881-a9ff2143d3f9\n"
            "Linked alerts: 1\n"
        ),
        created_by="agentic-funnel-backfill",
    )
    b = case_content_key(
        title="ESCU - Access LSASS Memory for Dump Creation - Rule",
        severity="medium",
        description=(
            "Auto-created by Agentic SOC 24h funnel backfill.\n"
            "Disposition: true_positive\n"
            "Primary alert: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n"
            "Linked alerts: 3\n"
        ),
        created_by="agentic-funnel-backfill",
    )
    assert a == b


def test_manual_cases_require_exact_description():
    a = case_content_key(
        title="Phish",
        severity="high",
        description="User reported phish",
        created_by="analyst@example.com",
    )
    b = case_content_key(
        title="Phish",
        severity="high",
        description="Different details",
        created_by="analyst@example.com",
    )
    assert a != b


def test_normalize_strips_agentic_noise():
    body = normalize_case_description(
        "Primary alert: 11111111-1111-1111-1111-111111111111 Linked alerts: 2 confidence=0.91",
        created_by="agentic-funnel",
    )
    assert "11111111" not in body
    assert "Linked alerts: N" in body
    assert "confidence=<n>" in body


def test_pick_canonical_case_prefers_richest_then_oldest():
    older = datetime(2026, 10, 1, tzinfo=UTC)
    newer = older + timedelta(hours=2)
    rich = {
        "id": uuid4(),
        "alert_ids": [uuid4(), uuid4()],
        "has_external_ref": False,
        "opened_at": newer,
    }
    poor_old = {
        "id": uuid4(),
        "alert_ids": [uuid4()],
        "has_external_ref": False,
        "opened_at": older,
    }
    assert pick_canonical_case([poor_old, rich])["id"] == rich["id"]


def test_pick_canonical_alert_prefers_cased():
    older = datetime(2026, 10, 1, tzinfo=UTC)
    a = {"id": uuid4(), "case_id": None, "created_at": older}
    b = {"id": uuid4(), "case_id": uuid4(), "created_at": older + timedelta(hours=1)}
    assert pick_canonical_alert([a, b])["id"] == b["id"]


def test_alert_display_key_ignores_source_event_ids():
    base = {
        "title": "ESCU - Access LSASS Memory for Dump Creation - Rule",
        "severity": "medium",
        "rule_id": "access_lsass_memory_for_dump_creation",
        "rule_name": "ESCU - Access LSASS Memory for Dump Creation - Rule",
        "disposition": "true_positive",
        "affected_hosts": [],
        "affected_ips": [],
        "affected_users": [],
    }
    a = {**base, "source_event_ids": ["evt-1"], "dedup_hash": "aaa"}
    b = {**base, "source_event_ids": ["evt-2"], "dedup_hash": "bbb"}
    assert alert_display_key(a) == alert_display_key(b)


def test_alert_display_key_collapses_same_rule_across_hosts():
    a = {
        "title": "ESCU - Access LSASS Memory for Dump Creation - Rule",
        "severity": "medium",
        "rule_id": "x",
        "disposition": "true_positive",
        "affected_hosts": ["host-a"],
        "affected_ips": [],
        "affected_users": [],
    }
    b = {**a, "affected_hosts": ["host-b"]}
    assert alert_display_key(a) == alert_display_key(b)


def test_merge_alert_entities_unions_hosts():
    rows = [
        {"affected_hosts": ["Host-A"], "affected_ips": ["1.1.1.1"], "affected_users": []},
        {"affected_hosts": ["host-a", "Host-B"], "affected_ips": [], "affected_users": ["alice"]},
    ]
    merged = merge_alert_entities(rows)
    assert merged["affected_hosts"] == ["Host-A", "Host-B"]
    assert merged["affected_ips"] == ["1.1.1.1"]
    assert merged["affected_users"] == ["alice"]


class _MappingResult:
    def __init__(self, rows: list[dict[str, object]]) -> None:
        self._rows = rows

    def mappings(self):
        return self

    def first(self) -> dict[str, object] | None:
        return self._rows[0] if self._rows else None

    def all(self) -> list[dict[str, object]]:
        return self._rows


class _ExactDedupeDb:
    def __init__(self, loser_rows: list[dict[str, object]]) -> None:
        self.loser_rows = loser_rows
        self.statements: list[str] = []

    async def execute(self, statement):
        sql = str(statement)
        self.statements.append(sql)
        if "SELECT id, case_id FROM alerts" in sql:
            return _MappingResult(self.loser_rows)
        return _MappingResult([])


@pytest.mark.asyncio
async def test_canonical_dedup_never_clears_case_membership_or_observation():
    uncased_id = uuid4()
    canonical_id = uuid4()
    db = _ExactDedupeDb([])

    await _mark_alerts_deduplicated(
        db,
        tenant_id=uuid4(),
        loser_ids=[uncased_id],
        canonical_id=canonical_id,
        preserve_case_membership=True,
    )

    funnel_updates = [
        sql
        for sql in db.statements
        if "UPDATE alerts" in sql
        and "funnel_stage = 'deduplicated'" in sql
    ]
    assert funnel_updates
    assert all("case_id = NULL" not in sql for sql in funnel_updates)
    assert all("AND canonical_alert_id IS NULL" in sql for sql in funnel_updates)
    assert all("correlation_state = 'deduplicated'" not in sql for sql in db.statements)
    assert any("canonical_alert_id = :cid" in sql for sql in db.statements)
    assert not any("UPDATE correlation_observations" in sql for sql in db.statements)
    assert not any("UPDATE aisoc_cases" in sql for sql in db.statements)


def test_exact_dedupe_source_attaches_case_witnesses_and_never_clears_case_id():
    source = (
        Path(__file__).resolve().parents[1]
        / "app"
        / "services"
        / "exact_dedupe.py"
    ).read_text(encoding="utf-8")

    assert "case_dedup_witnesses" in source
    assert "aisoc.allow_case_dedupe" in source
    assert "case_id = NULL" not in source
    assert "DELETE FROM aisoc_cases" not in source
    assert "correlation_state = 'deduplicated'" not in source
    assert "deduplicated_into_case" not in source


def test_dedupe_group_skips_existing_witnesses_and_scopes_cased_alerts_by_case():
    from app.services.exact_dedupe import _group_alerts_for_dedupe

    base = {
        "title": "rule",
        "severity": "high",
        "rule_id": "r",
        "rule_name": "r",
        "disposition": "true_positive",
    }
    case_a = uuid4()
    case_b = uuid4()
    a1 = {**base, "id": uuid4(), "case_id": case_a}
    a2 = {**base, "id": uuid4(), "case_id": case_a}
    b1 = {**base, "id": uuid4(), "case_id": case_b}
    witness = {**base, "id": uuid4(), "has_witness": True}
    free = {**base, "id": uuid4(), "case_id": None, "has_witness": False}
    groups = _group_alerts_for_dedupe(
        [a1, a2, b1, witness, free], v2=False, window_seconds=900
    )
    by_id = {str(row["id"]): key for key, rows in groups.items() for row in rows}
    assert str(witness["id"]) not in by_id
    assert by_id[str(a1["id"])] == by_id[str(a2["id"])]
    assert by_id[str(a1["id"])] != by_id[str(b1["id"])]
    assert by_id[str(a1["id"])] != by_id[str(free["id"])]


class _CaseDedupeDb:
    def __init__(self) -> None:
        self.statements: list[str] = []

    async def execute(self, statement):
        self.statements.append(str(statement))
        return _MappingResult([])


@pytest.mark.asyncio
async def test_cased_dedupe_keeps_case_id_and_writes_witness_rows():
    case_id = uuid4()
    db = _CaseDedupeDb()
    await _mark_alerts_deduplicated(
        db,
        tenant_id=uuid4(),
        loser_ids=[uuid4()],
        canonical_id=uuid4(),
        preserve_case_membership=True,
        case_id=case_id,
    )
    joined = "\n".join(db.statements)
    assert "aisoc.allow_case_dedupe" in joined
    assert "INSERT INTO case_dedup_witnesses" in joined
    assert "UPDATE aisoc_cases c" in joined
    assert "case_id = NULL" not in joined
    assert "case_id = :case_id" not in joined


def test_migration_134_allows_case_member_dedupe_behind_transaction_flag():
    migrations = Path(__file__).resolve().parents[1] / "migrations"
    m134 = (migrations / "134_case_member_dedupe_guard.sql").read_text(encoding="utf-8")
    assert "enforce_alerts_case_membership_guard" in m134
    assert "aisoc.allow_case_dedupe" in m134
    assert "aisoc.allow_case_unlink" in m134
    assert "OLD.funnel_stage IS DISTINCT FROM 'deduplicated'" in m134
    assert "NEW.funnel_stage = 'deduplicated'" in m134


def test_migration_119_opts_in_to_clearing_case_membership():
    migrations = Path(__file__).resolve().parents[1] / "migrations"
    m119 = (migrations / "119_correlation_dedup_hardening.sql").read_text(encoding="utf-8")
    unlink_opt_in = m119.index("SELECT set_config('aisoc.allow_case_unlink', 'on', true);")
    unlink_update = m119.index("UPDATE alerts\n   SET case_id = NULL")
    first_commit = m119.index("COMMIT;")

    assert 0 < unlink_opt_in < unlink_update < first_commit


def test_witness_migrations_define_table_guards_and_backfill():
    migrations = Path(__file__).resolve().parents[1] / "migrations"

    m131 = (migrations / "131_case_dedup_witnesses.sql").read_text(encoding="utf-8")
    assert "CREATE TABLE IF NOT EXISTS case_dedup_witnesses" in m131
    assert "trg_case_dedup_witness_guard" in m131
    assert "NEW.funnel_stage" not in m131
    assert "trg_alerts_case_membership_guard" not in m131
    assert "trg_cases_delete_guard" not in m131

    m132 = (migrations / "132_dedup_witness_backfill.sql").read_text(encoding="utf-8")
    assert "INSERT INTO case_dedup_witnesses" in m132
    assert "UPDATE alerts" not in m132
    assert "DELETE FROM aisoc_cases" not in m132

    m133 = (migrations / "133_case_membership_guards.sql").read_text(encoding="utf-8")
    assert "CREATE TRIGGER trg_alerts_case_membership_guard" not in m133
    assert "CREATE OR REPLACE FUNCTION enforce_alerts_case_membership_guard" not in m133
    assert "trg_cases_delete_guard" in m133
    assert "aisoc.allow_case_delete" in m133

    all_migrations = "\n".join(
        p.read_text(encoding="utf-8")
        for p in sorted(migrations.glob("*.sql"))
    )
    assert all_migrations.count("CREATE OR REPLACE FUNCTION enforce_alerts_case_membership_guard") == 1
