from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from app.db.splunk_rule_context_repo import (
    RuleContextTtlLru,
    clear_rule_context_cache,
    load_rule_contexts,
    replace_rule_context_snapshot,
)


class _Result:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows

    def mappings(self) -> "_Result":
        return self

    def all(self) -> list[dict[str, Any]]:
        return list(self._rows)


class _Connection:
    def __init__(self, rows: list[dict[str, Any]] | None = None) -> None:
        self.rows = list(rows or [])
        self.calls: list[tuple[str, Any]] = []

    async def execute(self, statement: Any, params: Any = None) -> _Result:
        self.calls.append((str(statement), params))
        return _Result(self.rows if len(self.calls) == 1 else [])


def test_rule_context_ttl_lru_has_bounded_capacity_and_expiry():
    now = [100.0]
    cache = RuleContextTtlLru(max_entries=2, ttl_seconds=60.0, clock=lambda: now[0])
    key_a = ("tenant", "connector", "rule-a")
    key_b = ("tenant", "connector", "rule-b")
    key_c = ("tenant", "connector", "rule-c")

    cache.put(key_a, {"search_name": "Rule A"})
    cache.put(key_b, {"search_name": "Rule B"})
    assert cache.get(key_a) == {"search_name": "Rule A"}
    cache.put(key_c, {"search_name": "Rule C"})

    assert cache.get(key_b) is None
    assert cache.get(key_a) == {"search_name": "Rule A"}

    now[0] += 61.0
    assert cache.get(key_a) is None


@pytest.mark.asyncio
async def test_load_rule_contexts_uses_one_scoped_batch_query():
    clear_rule_context_cache()
    tenant_id = uuid.uuid4()
    connector_id = uuid.uuid4()
    connection = _Connection([
        {
            "rule_key": "rule a",
            "rule_name": "Rule A",
            "spl": "`sysmon` | stats count by dest",
            "title_template": "Process $process_name$ on $dest$",
            "description_template": "Description for $dest$",
            "description": "Rule description",
            "dispatch_earliest": "-60m",
            "dispatch_latest": "now",
            "macro_definitions": [{"name": "sysmon", "definition": "index=*"}],
            "rule_id": None,
            "security_domain": "endpoint",
            "output_fields": ["dest", "process_name"],
            "field_kinds": {"dest": "host", "process_name": "process_name"},
            "observation_shape": "process_exec",
            "observation_key_columns": ["dest"],
            "key_columns_by_kind": {"host": ["dest"]},
        }
    ])

    contexts = await load_rule_contexts(
        connection,
        tenant_id=tenant_id,
        connector_id=connector_id,
        rule_names=["Rule A", "Rule Missing", "Rule A"],
    )

    assert len(connection.calls) == 1
    sql, params = connection.calls[0]
    assert "tenant_id = :tenant_id" in sql
    assert "connector_id = :connector_id" in sql
    assert params["rule_keys"] == ["rule a", "rule missing"]
    assert contexts["rule a"]["spl"].startswith("`sysmon`")
    assert contexts["rule a"]["macro_definitions"][0]["name"] == "sysmon"
    assert "rule missing" not in contexts


@pytest.mark.asyncio
async def test_replace_rule_context_snapshot_upserts_then_deletes_stale_rows():
    clear_rule_context_cache()
    tenant_id = uuid.uuid4()
    connector_id = uuid.uuid4()
    connection = _Connection()
    refreshed_at = datetime(2026, 12, 11, 10, 0, tzinfo=UTC)

    await replace_rule_context_snapshot(
        connection,
        tenant_id=tenant_id,
        connector_id=connector_id,
        entries=[{
            "rule_name": "Rule A",
            "spl": "`sysmon` | stats count by dest",
            "title_template": "Rule $dest$",
            "description_template": "Description $dest$",
            "description": "Description",
            "is_enabled": False,
            "cron_schedule": "*/15 * * * *",
            "earliest": "-60m",
            "latest": "now",
            "macros": [{"name": "sysmon", "definition": "index=*"}],
            "rule_id": None,
            "security_domain": "endpoint",
            "output_fields": ["dest"],
            "field_kinds": {"dest": "host"},
            "observation_shape": "host_activity",
            "observation_key_columns": ["dest"],
            "key_columns_by_kind": {"host": ["dest"]},
        }],
        refreshed_at=refreshed_at,
    )

    assert len(connection.calls) == 2
    upsert_sql, upsert_params = connection.calls[0]
    delete_sql, delete_params = connection.calls[1]
    assert "ON CONFLICT (tenant_id, connector_id, rule_key)" in upsert_sql
    assert isinstance(upsert_params, list)
    assert json.loads(upsert_params[0]["macro_definitions"])[0]["name"] == "sysmon"
    assert upsert_params[0]["is_enabled"] is False
    assert upsert_params[0]["cron_schedule"] == "*/15 * * * *"
    assert upsert_params[0]["dispatch_earliest"] == "-60m"
    assert upsert_params[0]["dispatch_latest"] == "now"
    assert upsert_params[0]["refreshed_at"] == refreshed_at
    assert set(upsert_params[0]).isdisjoint({
        "security_domain",
        "output_fields",
        "field_kinds",
        "observation_shape",
        "observation_key_columns",
        "key_columns_by_kind",
        "rule_id",
    })
    assert "DELETE FROM splunk_rule_context" in delete_sql
    assert delete_params["rule_keys"] == ["rule a"]
