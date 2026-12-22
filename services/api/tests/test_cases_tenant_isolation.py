"""Tenant-isolation tests for the /cases API (regression: P2-W1).

Mirrors ``test_hunts_tenant_isolation.py`` (Batch 2 / C-2): call the endpoint
functions directly with a mocked :class:`DBSession` and assert that **every**
SQL statement touching ``aisoc_cases``, ``aisoc_case_comments`` or
``aisoc_case_tasks`` filters on ``tenant_id = :tenant_id`` *and* binds the
caller's tenant id.

The contract being protected: under no circumstances should an authenticated
caller be able to read or mutate a case, comment, or task belonging to a
different tenant — including via the human-readable ``INC-NNN`` short id.
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from app.api.v1.deps import CurrentUser
from app.api.v1.endpoints.cases import (
    AddAlertsRequest,
    AddCommentRequest,
    CreateCaseRequest,
    CreateTaskRequest,
    UpdateCaseRequest,
    UpdateObservablesRequest,
    UpdateTaskRequest,
    _append_case_text_search,
    _resolve_case_id,
    add_alerts,
    add_comment,
    case_timeline,
    create_case,
    create_task,
    evidence_report,
    get_case,
    get_case_totals,
    list_cases,
    list_comments,
    list_tasks,
    update_case,
    update_observables,
    update_task,
)
from fastapi import HTTPException

# ────────────────────────────────────────────────────────────────────────────
# Fixtures / helpers
# ────────────────────────────────────────────────────────────────────────────


def _user(tenant_id: uuid.UUID | None = None) -> CurrentUser:
    return CurrentUser(
        user_id=uuid.uuid4(),
        tenant_id=tenant_id or uuid.uuid4(),
        role="analyst",
        email="analyst@example.com",
    )


def _case_row(**overrides: Any) -> MagicMock:
    """A row object shaped like a SQLAlchemy ``aisoc_cases`` result."""
    row = MagicMock()
    now = datetime.now(UTC)
    defaults = {
        "id": uuid.uuid4(),
        "case_number": "INC-001",
        "title": "Phish wave",
        "description": "Phishing detected",
        "severity": "high",
        "status": "new",
        "assignee": "analyst@example.com",
        "mitre_techniques": [],
        "alert_ids": [],
        "observable_graph": {},
        "evidence_chain": [],
        "compliance_frameworks": [],
        "opened_at": now,
        "triaged_at": None,
        "resolved_at": None,
        "closed_at": None,
        "created_at": now,
        "updated_at": now,
        "created_by": "analyst@example.com",
        "tags": {},
        "sla_due_at": None,
    }
    defaults.update(overrides)
    for k, v in defaults.items():
        setattr(row, k, v)
    return row


def _task_row(**overrides: Any) -> MagicMock:
    row = MagicMock()
    now = datetime.now(UTC)
    defaults = {
        "id": uuid.uuid4(),
        "title": "Investigate sender",
        "status": "todo",
        "assignee": None,
        "due_at": None,
        "created_at": now,
    }
    defaults.update(overrides)
    for k, v in defaults.items():
        setattr(row, k, v)
    return row


def _comment_row(**overrides: Any) -> MagicMock:
    row = MagicMock()
    now = datetime.now(UTC)
    defaults = {
        "id": uuid.uuid4(),
        "case_id": uuid.uuid4(),
        "author": "analyst@example.com",
        "body": "note body",
        "is_system": False,
        "created_at": now,
    }
    defaults.update(overrides)
    for k, v in defaults.items():
        setattr(row, k, v)
    return row


def _mk_db(rows: list[Any]) -> MagicMock:
    """Mock DBSession that returns queued rows one execute() at a time."""
    db = MagicMock()
    db.executed = []
    iterator = iter(rows)

    async def _execute(clause: Any, *args: Any, **kwargs: Any) -> MagicMock:
        sql = str(clause)
        try:
            params = dict(clause.compile().params) if hasattr(clause, "compile") else {}
        except Exception:  # pragma: no cover — defensive: never crash the mock.
            params = {}
        db.executed.append((sql, params))
        try:
            payload = next(iterator)
        except StopIteration:
            payload = None
        result = MagicMock()
        if isinstance(payload, list):
            result.fetchall = MagicMock(return_value=payload)
            result.fetchone = MagicMock(return_value=payload[0] if payload else None)
        else:
            result.fetchone = MagicMock(return_value=payload)
            result.fetchall = MagicMock(return_value=[payload] if payload else [])
        return result

    db.execute = AsyncMock(side_effect=_execute)
    db.commit = AsyncMock()
    db.rollback = AsyncMock()
    return db


_TENANT_TABLES = ("aisoc_cases", "aisoc_case_comments", "aisoc_case_tasks")


def _assert_tenant_scoped(executed: list[tuple[str, dict[str, Any]]], tenant_id: uuid.UUID) -> None:
    """Every executed statement against a tenant-owned table must scope on tenant_id."""
    assert executed, "expected at least one DB call"
    for sql, params in executed:
        normalized = re.sub(r"\s+", " ", sql).lower()
        if any(table in normalized for table in _TENANT_TABLES):
            assert "tenant_id" in normalized, f"tenant_id missing from SQL: {sql}"
            assert "tenant_id" in params, f"tenant_id not bound for SQL: {sql}"
            assert params["tenant_id"] == tenant_id, f"wrong tenant bound: {params['tenant_id']} != {tenant_id}"


# ────────────────────────────────────────────────────────────────────────────
# _resolve_case_id — the human-readable INC-NNN form must be tenant-scoped
# ────────────────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_resolve_case_id_uuid_does_not_hit_db() -> None:
    """UUID identifiers are returned as-is; per-endpoint queries enforce tenant."""
    user = _user()
    db = _mk_db([])  # no rows; if a query fires, fetch will return None.
    target = uuid.uuid4()
    result = await _resolve_case_id(str(target), db, user.tenant_id)
    assert result == target
    # No DB round-trip needed for the UUID branch.
    assert db.executed == []


@pytest.mark.asyncio
async def test_resolve_case_id_case_number_scopes_by_tenant() -> None:
    user = _user()
    expected_id = uuid.uuid4()
    row = MagicMock()
    row.id = expected_id
    db = _mk_db([row])
    result = await _resolve_case_id("INC-001", db, user.tenant_id)
    assert result == expected_id
    sql, params = db.executed[0]
    normalized = re.sub(r"\s+", " ", sql).lower()
    assert "tenant_id = :tenant_id" in normalized
    assert params["tenant_id"] == user.tenant_id
    assert params["case_number"] == "INC-001"


@pytest.mark.asyncio
async def test_resolve_case_id_cross_tenant_returns_404() -> None:
    """Tenant B's INC-001 must 404 for tenant A even if it exists somewhere."""
    user = _user()
    db = _mk_db([None])
    with pytest.raises(HTTPException) as exc:
        await _resolve_case_id("INC-001", db, user.tenant_id)
    assert exc.value.status_code == 404
    _assert_tenant_scoped(db.executed, user.tenant_id)


# ────────────────────────────────────────────────────────────────────────────
# list_cases / get_case
# ────────────────────────────────────────────────────────────────────────────


def test_list_cases_separates_page_from_totals() -> None:
    from pathlib import Path

    cases_source = (
        Path(__file__).resolve().parents[1]
        / "app/api/v1/endpoints/cases.py"
    ).read_text(encoding="utf-8")

    list_source = cases_source.split('async def list_cases(', 1)[1].split('async def get_case(', 1)[0]
    assert 'aggregate_q' not in list_source
    assert 'status_q' not in list_source
    assert '@router.get("/totals"' in cases_source


@pytest.mark.asyncio
async def test_list_cases_scopes_by_tenant() -> None:
    user = _user()
    count_row = MagicMock()
    count_row.n = 2
    status_row = MagicMock()
    status_row.status = "new"
    status_row.n = 2
    live_count = MagicMock()
    live_count.distinct_alerts = 1
    live_count.occurrences = 1
    live_count.count = 1
    db = _mk_db([
        [_case_row(title="A"), _case_row(title="B")],
        [],
        live_count,
        live_count,
        count_row,
    ])
    result = await list_cases(db=db, user=user, status_filter=None, severity=None, assignee=None,
                              creation_method=None, limit=50, offset=0)
    assert len(result.cases) == 2
    assert result.total == 2
    assert result.status_totals == {}
    assert result.alert_total == 0
    assert result.rule_total == 0
    assert not any("aggregate" in sql.lower() for sql, _ in db.executed)
    _assert_tenant_scoped(db.executed, user.tenant_id)


@pytest.mark.asyncio
async def test_get_case_totals_is_cached_and_tenant_scoped() -> None:
    from app.api.v1.endpoints.cases import clear_case_totals_cache

    clear_case_totals_cache()
    user = _user()
    status_row = MagicMock()
    status_row.status = "new"
    status_row.n = 130
    alert_row = MagicMock()
    alert_row.alert_total = 2830
    rule_row = MagicMock()
    rule_row.rule_total = 90
    pending_row = MagicMock()
    pending_row.triage_pending_alert_total = 7
    db = _mk_db([[status_row], alert_row, rule_row, pending_row])

    first = await get_case_totals(
        db=db,
        user=user,
        severity=None,
        assignee=None,
        search=None,
        entity_type=None,
        entity_value=None,
        creation_method=None,
        include_merged=False,
        date_field="updated_at",
        date_from=datetime(2026, 12, 1, tzinfo=UTC),
        date_to=datetime(2026, 12, 15, tzinfo=UTC),
    )
    second = await get_case_totals(
        db=db,
        user=user,
        severity=None,
        assignee=None,
        search=None,
        entity_type=None,
        entity_value=None,
        creation_method=None,
        include_merged=False,
        date_field="updated_at",
        date_from=datetime(2026, 12, 1, tzinfo=UTC),
        date_to=datetime(2026, 12, 15, tzinfo=UTC),
    )

    assert first.status_totals == {"new": 130}
    assert first.alert_total == 2830
    assert first.rule_total == 90
    assert first.triage_pending_alert_total == 7
    assert second == first
    assert len(db.executed) == 4
    joined = " ".join(sql.lower() for sql, _ in db.executed)
    assert "updated_at >= :date_from" in joined
    assert "updated_at <= :date_to" in joined
    assert "alerts" in joined
    assert "triage_pending" in joined
    _assert_tenant_scoped(db.executed, user.tenant_id)


@pytest.mark.asyncio
async def test_list_cases_rejects_reversed_date_range() -> None:
    user = _user()
    db = _mk_db([])

    with pytest.raises(HTTPException) as exc:
        await list_cases(
            db=db,
            user=user,
            status_filter=None,
            severity=None,
            assignee=None,
            creation_method=None,
            include_merged=False,
            date_field="created_at",
            date_from=datetime(2026, 12, 15, tzinfo=UTC),
            date_to=datetime(2026, 12, 1, tzinfo=UTC),
            limit=50,
            offset=0,
        )

    assert exc.value.status_code == 422


def test_case_text_search_is_shared_by_list_and_totals() -> None:
    where_clauses: list[str] = ["tenant_id = :tenant_id"]
    params: dict[str, Any] = {"tenant_id": uuid.uuid4()}

    _append_case_text_search(where_clauses, params, "administrator")

    predicate = " ".join(where_clauses).lower()
    assert "case_entities" in predicate
    assert "case_observation_members" in predicate
    assert "llm_payload::text" in predicate
    assert params["search"] == "%administrator%"
    assert params["entity_search"] == "%administrator%"


def test_cases_totals_exposes_pending_triage_contract() -> None:
    from pathlib import Path

    source = (
        Path(__file__).resolve().parents[1]
        / "app/api/v1/endpoints/cases.py"
    ).read_text(encoding="utf-8")

    assert "triage_pending_alert_total" in source
    assert "NULLIF(BTRIM(COALESCE(a.disposition, '')), '') IS NULL" in source
    assert "a.created_at > now() - make_interval(secs => :triage_grace_seconds)" in source


@pytest.mark.asyncio
async def test_list_cases_sort_defaults_to_updated_at_desc_and_accepts_created_at() -> None:
    user = _user()
    db = _mk_db([[], [], [], [], MagicMock(n=0), []])

    await list_cases(db=db, user=user, status_filter=None, severity=None, assignee=None,
                     creation_method=None, search=None, include_merged=False, limit=20, offset=0,
                     sort_field="updated_at", sort_direction="desc")
    sql, _ = db.executed[0]
    normalized = re.sub(r"\s+", " ", sql).lower()
    assert "order by updated_at desc, id desc" in normalized


@pytest.mark.asyncio
async def test_list_cases_date_filter_is_tenant_scoped_and_exact() -> None:
    user = _user()
    count_row = MagicMock(n=0)
    db = _mk_db([[], count_row, []])

    await list_cases(
        db=db,
        user=user,
        status_filter=None,
        severity=None,
        assignee=None,
        creation_method=None,
        include_merged=False,
        date_field="updated_at",
        date_from=datetime(2026, 12, 1, tzinfo=UTC),
        date_to=datetime(2026, 12, 15, tzinfo=UTC),
        limit=50,
        offset=0,
    )

    sql, params = db.executed[0]
    normalized = re.sub(r"\s+", " ", sql).lower()
    assert "updated_at >= :date_from" in normalized
    assert "updated_at <= :date_to" in normalized
    assert "tenant_id = :tenant_id" in normalized
    assert params["tenant_id"] == user.tenant_id
    assert "date_from" in params
    assert "date_to" in params


@pytest.mark.asyncio
async def test_list_cases_with_filters_keeps_tenant_scope() -> None:
    user = _user()
    count_row = MagicMock()
    count_row.n = 0
    db = _mk_db([[], count_row, []])
    await list_cases(
        db=db,
        user=user,
        status_filter="investigating",
        severity="high",
        assignee="analyst@example.com",
        creation_method=None,
        limit=50,
        offset=0,
    )
    sql, params = db.executed[0]
    normalized = re.sub(r"\s+", " ", sql).lower()
    assert "tenant_id = :tenant_id" in normalized
    assert params["tenant_id"] == user.tenant_id
    assert params["status"] == "investigating"
    assert params["severity"] == "high"


@pytest.mark.asyncio
async def test_get_case_cross_tenant_returns_404() -> None:
    user = _user()
    db = _mk_db([None])
    with pytest.raises(HTTPException) as exc:
        await get_case(case_id=str(uuid.uuid4()), db=db, user=user)
    assert exc.value.status_code == 404
    _assert_tenant_scoped(db.executed, user.tenant_id)


@pytest.mark.asyncio
async def test_get_case_returns_row_when_tenant_matches() -> None:
    user = _user()
    cid = uuid.uuid4()
    db = _mk_db([_case_row(id=cid)])
    result = await get_case(case_id=str(cid), db=db, user=user)
    assert result.id == cid
    _assert_tenant_scoped(db.executed, user.tenant_id)


# ────────────────────────────────────────────────────────────────────────────
# create_case — INSERT must carry tenant_id
# ────────────────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_create_case_binds_tenant_id() -> None:
    user = _user()
    db = _mk_db([_case_row(title="phish")])
    result = await create_case(
        body=CreateCaseRequest(title="phish wave", severity="high"),
        db=db,
        user=user,
    )
    assert result.title == "phish"
    sql, params = db.executed[0]
    normalized = re.sub(r"\s+", " ", sql).lower()
    assert "insert into aisoc_cases" in normalized
    assert "tenant_id" in normalized
    assert params["tenant_id"] == user.tenant_id


@pytest.mark.asyncio
async def test_create_case_rejects_unclaimable_alert_before_insert() -> None:
    user = _user()
    requested_id = uuid.uuid4()
    missing_db = _mk_db([[]])

    with pytest.raises(HTTPException) as exc:
        await create_case(
            body=CreateCaseRequest(
                title="Manual investigation",
                severity="high",
                alert_ids=[requested_id],
            ),
            db=missing_db,
            user=user,
        )

    assert exc.value.status_code == 409
    assert exc.value.detail["error"] == "alerts_not_claimable"
    assert exc.value.detail["alert_ids"] == [str(requested_id)]
    assert missing_db.rollback.await_count == 1
    assert all(
        "insert into aisoc_cases" not in sql.lower()
        for sql, _params in missing_db.executed
    )
    _assert_tenant_scoped(missing_db.executed, user.tenant_id)


@pytest.mark.asyncio
async def test_create_case_claims_selected_alerts_in_one_commit() -> None:
    user = _user()
    alert_id = uuid.uuid4()
    case_id = uuid.uuid4()
    selected_row = MagicMock(
        id=alert_id,
        case_id=None,
        canonical_alert_id=None,
        funnel_stage="triaged",
    )
    created_row = _case_row(id=case_id, alert_ids=[alert_id])
    db = _mk_db([[selected_row], created_row, [(alert_id,)], []])

    result = await create_case(
        body=CreateCaseRequest(
            title="Manual investigation",
            severity="high",
            alert_ids=[alert_id],
        ),
        db=db,
        user=user,
    )

    assert result.id == case_id
    assert result.alert_ids == [alert_id]
    assert db.commit.await_count == 1
    assert db.rollback.await_count == 0
    claim_sql, claim_params = db.executed[2]
    normalized_claim = re.sub(r"\s+", " ", claim_sql).lower()
    assert "update alerts" in normalized_claim
    assert "attached_via = 'manual'" in normalized_claim
    assert "correlation_state = 'cased'" in normalized_claim
    assert "case_id is null" in normalized_claim
    assert "canonical_alert_id is null" in normalized_claim
    _insert_sql, insert_params = db.executed[1]
    assert claim_params["case_id"] == insert_params["id"]
    assert claim_params["tenant_id"] == user.tenant_id
    _assert_tenant_scoped(db.executed, user.tenant_id)


# ────────────────────────────────────────────────────────────────────────────
# update_case / add_alerts / update_observables — cross-tenant must 404
# ────────────────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_update_case_cross_tenant_returns_404() -> None:
    user = _user()
    db = _mk_db([None])  # SELECT existing returns no row.
    with pytest.raises(HTTPException) as exc:
        await update_case(
            case_id=str(uuid.uuid4()),
            body=UpdateCaseRequest(title="rename"),
            db=db,
            user=user,
        )
    assert exc.value.status_code == 404
    _assert_tenant_scoped(db.executed, user.tenant_id)


@pytest.mark.asyncio
async def test_update_case_scopes_update_statement() -> None:
    user = _user()
    cid = uuid.uuid4()
    existing = MagicMock()
    existing.status = "new"
    db = _mk_db([existing, _case_row(id=cid, title="renamed")])
    await update_case(
        case_id=str(cid),
        body=UpdateCaseRequest(title="renamed"),
        db=db,
        user=user,
    )
    # Two statements: SELECT then UPDATE. Both must scope by tenant_id.
    assert len(db.executed) >= 2
    _assert_tenant_scoped(db.executed, user.tenant_id)
    upd_sql, upd_params = db.executed[1]
    assert "update aisoc_cases" in re.sub(r"\s+", " ", upd_sql).lower()
    assert upd_params["tenant_id"] == user.tenant_id


@pytest.mark.asyncio
async def test_add_alerts_cross_tenant_cannot_claim_or_update_case() -> None:
    user = _user()
    db = _mk_db([[]])  # No alert satisfies the tenant-scoped UPDATE.
    with pytest.raises(HTTPException) as exc:
        await add_alerts(
            case_id=str(uuid.uuid4()),
            body=AddAlertsRequest(alert_ids=[uuid.uuid4()]),
            db=db,
            user=user,
        )
    assert exc.value.status_code == 422
    assert exc.value.detail["error"] == "no_linkable_alerts"
    assert len(db.executed) == 1
    query, params = db.executed[0]
    assert "tenant_id = :tenant_id" in query and params["tenant_id"] == user.tenant_id


@pytest.mark.asyncio
async def test_update_observables_cross_tenant_returns_404() -> None:
    user = _user()
    db = _mk_db([None])
    with pytest.raises(HTTPException) as exc:
        await update_observables(
            case_id=str(uuid.uuid4()),
            body=UpdateObservablesRequest(nodes=[], edges=[]),
            db=db,
            user=user,
        )
    assert exc.value.status_code == 404
    _assert_tenant_scoped(db.executed, user.tenant_id)


# ────────────────────────────────────────────────────────────────────────────
# Comments — INSERT and SELECT must both carry tenant_id
# ────────────────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_add_comment_cross_tenant_returns_404() -> None:
    user = _user()
    db = _mk_db([None])  # parent case check returns no row.
    with pytest.raises(HTTPException) as exc:
        await add_comment(
            case_id=str(uuid.uuid4()),
            body=AddCommentRequest(body="hi"),
            db=db,
            user=user,
        )
    assert exc.value.status_code == 404
    _assert_tenant_scoped(db.executed, user.tenant_id)


@pytest.mark.asyncio
async def test_add_comment_inserts_with_tenant_id() -> None:
    user = _user()
    cid = uuid.uuid4()
    db = _mk_db([_case_row(id=cid), _comment_row(case_id=cid)])
    await add_comment(
        case_id=str(cid),
        body=AddCommentRequest(body="manual note"),
        db=db,
        user=user,
    )
    # Two statements: parent SELECT then INSERT. Both must scope by tenant_id.
    assert len(db.executed) == 2
    _assert_tenant_scoped(db.executed, user.tenant_id)
    ins_sql, ins_params = db.executed[1]
    normalized = re.sub(r"\s+", " ", ins_sql).lower()
    assert "insert into aisoc_case_comments" in normalized
    assert ins_params["tenant_id"] == user.tenant_id


@pytest.mark.asyncio
async def test_list_comments_scopes_by_tenant() -> None:
    user = _user()
    cid = uuid.uuid4()
    db = _mk_db([[_comment_row(case_id=cid)]])
    result = await list_comments(case_id=str(cid), db=db, user=user)
    assert len(result) == 1
    _assert_tenant_scoped(db.executed, user.tenant_id)
    sql, params = db.executed[0]
    normalized = re.sub(r"\s+", " ", sql).lower()
    assert "from aisoc_case_comments" in normalized
    assert "tenant_id = :tenant_id" in normalized
    assert params["tenant_id"] == user.tenant_id


# ────────────────────────────────────────────────────────────────────────────
# Evidence / timeline
# ────────────────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_evidence_report_cross_tenant_returns_404() -> None:
    user = _user()
    db = _mk_db([None])
    with pytest.raises(HTTPException) as exc:
        await evidence_report(case_id=str(uuid.uuid4()), db=db, user=user)
    assert exc.value.status_code == 404
    _assert_tenant_scoped(db.executed, user.tenant_id)


@pytest.mark.asyncio
async def test_case_timeline_cross_tenant_returns_404() -> None:
    user = _user()
    db = _mk_db([None])
    with pytest.raises(HTTPException) as exc:
        await case_timeline(case_id=str(uuid.uuid4()), db=db, user=user)
    assert exc.value.status_code == 404
    _assert_tenant_scoped(db.executed, user.tenant_id)


@pytest.mark.asyncio
async def test_case_timeline_scopes_comments_and_tasks() -> None:
    user = _user()
    cid = uuid.uuid4()
    # Sequence: case row → comments → (no alerts loop) → tasks
    db = _mk_db(
        [
            _case_row(id=cid),
            [_comment_row(case_id=cid)],
            [_task_row()],
        ]
    )
    await case_timeline(case_id=str(cid), db=db, user=user)
    _assert_tenant_scoped(db.executed, user.tenant_id)
    # Verify both the comments and tasks queries reference their tenant column.
    joined = " | ".join(re.sub(r"\s+", " ", s).lower() for s, _ in db.executed)
    assert "from aisoc_case_comments" in joined
    assert "from aisoc_case_tasks" in joined


# ────────────────────────────────────────────────────────────────────────────
# Tasks
# ────────────────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_list_tasks_cross_tenant_returns_404() -> None:
    user = _user()
    db = _mk_db([None])  # parent check returns no row.
    with pytest.raises(HTTPException) as exc:
        await list_tasks(case_id=str(uuid.uuid4()), db=db, user=user)
    assert exc.value.status_code == 404
    _assert_tenant_scoped(db.executed, user.tenant_id)


@pytest.mark.asyncio
async def test_list_tasks_scopes_by_tenant() -> None:
    user = _user()
    cid = uuid.uuid4()
    db = _mk_db([_case_row(id=cid), [_task_row(), _task_row()]])
    result = await list_tasks(case_id=str(cid), db=db, user=user)
    assert len(result) == 2
    _assert_tenant_scoped(db.executed, user.tenant_id)
    # Second statement is the tasks SELECT; check it filters by tenant_id.
    sql, params = db.executed[1]
    normalized = re.sub(r"\s+", " ", sql).lower()
    assert "from aisoc_case_tasks" in normalized
    assert "tenant_id = :tenant_id" in normalized
    assert params["tenant_id"] == user.tenant_id


@pytest.mark.asyncio
async def test_create_task_cross_tenant_returns_404() -> None:
    user = _user()
    db = _mk_db([None])
    with pytest.raises(HTTPException) as exc:
        await create_task(
            case_id=str(uuid.uuid4()),
            body=CreateTaskRequest(title="Investigate"),
            db=db,
            user=user,
        )
    assert exc.value.status_code == 404
    _assert_tenant_scoped(db.executed, user.tenant_id)


@pytest.mark.asyncio
async def test_create_task_inserts_with_tenant_id() -> None:
    user = _user()
    cid = uuid.uuid4()
    db = _mk_db([_case_row(id=cid), _task_row()])
    await create_task(
        case_id=str(cid),
        body=CreateTaskRequest(title="Investigate"),
        db=db,
        user=user,
    )
    assert len(db.executed) == 2
    _assert_tenant_scoped(db.executed, user.tenant_id)
    ins_sql, ins_params = db.executed[1]
    normalized = re.sub(r"\s+", " ", ins_sql).lower()
    assert "insert into aisoc_case_tasks" in normalized
    assert ins_params["tenant_id"] == user.tenant_id


@pytest.mark.asyncio
async def test_update_task_cross_tenant_returns_404() -> None:
    user = _user()
    cid = uuid.uuid4()
    db = _mk_db([None])  # UPDATE ... RETURNING yields nothing.
    with pytest.raises(HTTPException) as exc:
        await update_task(
            case_id=str(cid),
            task_id=uuid.uuid4(),
            body=UpdateTaskRequest(status="in_progress"),
            db=db,
            user=user,
        )
    assert exc.value.status_code == 404
    _assert_tenant_scoped(db.executed, user.tenant_id)


@pytest.mark.asyncio
async def test_update_task_scopes_update_statement() -> None:
    user = _user()
    cid = uuid.uuid4()
    db = _mk_db([_task_row()])
    await update_task(
        case_id=str(cid),
        task_id=uuid.uuid4(),
        body=UpdateTaskRequest(status="done"),
        db=db,
        user=user,
    )
    _assert_tenant_scoped(db.executed, user.tenant_id)
    upd_sql, upd_params = db.executed[0]
    normalized = re.sub(r"\s+", " ", upd_sql).lower()
    assert "update aisoc_case_tasks" in normalized
    assert upd_params["tenant_id"] == user.tenant_id
