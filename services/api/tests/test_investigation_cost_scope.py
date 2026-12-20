"""Static and in-process coverage for run cost schema and workspace isolation."""

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest

from app.api.v1.endpoints import insights, investigations
from app.services import cost_dashboard


def test_fresh_migration_chain_creates_cost_aggregates_before_call_ids():
    migrations = Path(__file__).resolve().parents[1] / "migrations"
    files = sorted(migrations.glob("*.sql"))
    aggregate = migrations / "020_soc_metrics_h2.sql"
    usage = migrations / "097_run_usage.sql"
    assert files.index(aggregate) < files.index(usage)
    schema = " ".join(aggregate.read_text().lower().split())
    assert "create table if not exists aisoc_run_costs (" in schema
    assert "primary key (run_id, tenant_id, model)" in schema
    assert "on aisoc_run_costs (tenant_id, run_id)" in schema
    for field in ("total_prompt_tokens", "total_completion_tokens", "total_cost_usd", "total_latency_ms", "call_count", "recorded_at"):
        assert field in schema
    assert "PRIMARY KEY (tenant_id, run_id, call_id)" in usage.read_text()


class _SqlFixture:
    """SQLite executes the portable tenant predicates on synthetic rows."""

    def __init__(self, connection):
        self.connection = connection

    async def execute(self, query, params):
        bound = {key: value.isoformat(" ") if isinstance(value, datetime) else value for key, value in params.items()}
        cursor = self.connection.execute(str(query), bound)
        rows = [dict(row) for row in cursor]
        for row in rows:
            if "started_at" in row:
                row["started_at"] = datetime.fromisoformat(row["started_at"])
        return _Result(rows)


class _Result(list):
    def mappings(self):
        return self

    def all(self):
        return self

    def first(self):
        return self[0] if self else None


@pytest.mark.asyncio
async def test_cost_readers_exclude_rows_tagged_to_other_tenants_or_legacy_aliases():
    owner, foreign, run, foreign_run = (uuid4() for _ in range(4))
    start = datetime(2026, 1, 1, tzinfo=UTC)
    with sqlite3.connect(":memory:") as db:
        db.row_factory = sqlite3.Row
        db.executescript("""
            CREATE TABLE investigation_runs (id TEXT, tenant_id TEXT, case_id TEXT, started_at TEXT);
            CREATE TABLE aisoc_run_costs (
                run_id TEXT, tenant_id TEXT, model TEXT, total_prompt_tokens INTEGER,
                total_completion_tokens INTEGER, total_cost_usd REAL,
                total_latency_ms REAL, call_count INTEGER);
        """)
        db.executemany("INSERT INTO investigation_runs VALUES (?, ?, ?, ?)", [
            (str(run), str(owner), "owned-case", start.isoformat(" ")),
            (str(foreign_run), str(foreign), "foreign-case", start.isoformat(" ")),
        ])
        db.executemany("INSERT INTO aisoc_run_costs VALUES (?, ?, ?, 2, 1, ?, 10, 1)", [
            (str(run), str(owner), "owned-model", 0.25),
            (str(run), str(foreign), "foreign-tag-same-run", 42),
            (str(run), "default", "legacy-tag-same-run", 99),
            (str(foreign_run), str(owner), "spoofed-own-tag", 101),
        ])
        fixture = _SqlFixture(db)
        end = start + timedelta(days=1)
        costs = await cost_dashboard._fetch_cost_rows(fixture, owner, start, end)
        assert [(cost.case_id, cost.model, cost.cost_usd) for cost in costs] == [("owned-case", "owned-model", 0.25)]
        models = await investigations._fetch_model_costs(fixture, run, owner)
        assert [(model.model, model.total_cost_usd) for model in models] == [("owned-model", 0.25)]
        assert await insights._llm_cost_aggregate(fixture, owner, start, end) == (0.25, 1)
        assert sum(await insights._llm_cost_sparkline(fixture, owner, start, end)) == 0.25
