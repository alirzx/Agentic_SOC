"""An unknown rule borrows its identity from the catalog rules it resembles.

`infer_schema_from_neighbours` answers the question the payload cannot: a field
list says what an alert carries, not which column identifies the action. The
catalog knows, because 2181 rules declare their own output columns, so
``rules_emitting(field)`` turns "these fields" into "this shape and this key".

The two positive tests use real notable payloads from the 166-alert corpus: the
columns come from an actual alert, and the expected shape/keys are what the
catalog says for the rule that produced it. The inference is never told that
rule's name.
"""

from __future__ import annotations

import asyncio
from typing import Any

from app.services.rule_catalog import get_catalog
from app.services.rule_schema_resolver import (
    _INSERT,
    _SELECT,
    MIN_COLUMN_COVERAGE,
    MIN_SHARED_COLUMNS,
    RuleSchemaResolver,
    infer_schema_from_neighbours,
)

SMB_RULE = "ESCU - Executable File Written in Administrative SMB Share - Rule"
LSASS_RULE = "ESCU - Access LSASS Memory for Dump Creation - Rule"
UNKNOWN_RULE = "Tenant - Custom Detection - Rule"


def _alert_fields(corpus: list[dict[str, Any]], rule_name: str) -> dict[str, Any]:
    for payload in corpus:
        if payload.get("rule_name") == rule_name:
            return dict(payload.get("alert_fields") or {})
    raise AssertionError(f"{rule_name} is not in the corpus")


def test_smb_columns_borrow_the_smb_shape_and_key_columns(corpus):
    fields = _alert_fields(corpus, SMB_RULE)
    schema = infer_schema_from_neighbours(UNKNOWN_RULE, fields, get_catalog())

    assert schema is not None
    assert schema.observation_shape == "smb_write"
    assert schema.observation_key_columns == ("dest", "src_user", "RelativeTargetName", "ShareName")
    assert schema.derived_from == "catalog_neighbors"
    # The rule's *own* output set is still unknown: a payload is not a search.
    assert schema.output_fields_known is False


def test_lsass_columns_borrow_the_process_injection_key_columns(corpus):
    fields = _alert_fields(corpus, LSASS_RULE)
    schema = infer_schema_from_neighbours(UNKNOWN_RULE, fields, get_catalog())

    assert schema is not None
    assert schema.observation_shape == "process_injection"
    assert schema.observation_key_columns == ("dest", "SourceProcessGUID", "TargetProcessGUID")


def test_every_adopted_key_column_is_one_the_alert_actually_carries(corpus):
    """Borrowing a column the payload lacks would add a constant empty key part."""

    fields = _alert_fields(corpus, LSASS_RULE)
    schema = infer_schema_from_neighbours(UNKNOWN_RULE, fields, get_catalog())

    assert schema is not None
    assert set(schema.observation_key_columns) <= set(fields)


def test_unknown_columns_have_no_neighbour():
    schema = infer_schema_from_neighbours(UNKNOWN_RULE, {"alpha": 1, "beta": 2}, get_catalog())
    assert schema is None


def test_a_single_shared_column_is_not_evidence():
    """`dest` alone appears on hundreds of unrelated rules."""

    catalog = get_catalog()
    # The premise: one column would match dozens of unrelated rules.
    assert len(catalog.rules_emitting("dest")) > MIN_SHARED_COLUMNS * 10
    assert infer_schema_from_neighbours(UNKNOWN_RULE, {"dest": "win-dc"}, catalog) is None


def test_mostly_unknown_columns_are_not_evidence(corpus):
    fields = _alert_fields(corpus, SMB_RULE)
    known = len(fields)
    fields.update({f"unknown_column_{index}": "x" for index in range(known * 2)})
    # Even if every catalogued column matched, coverage is 1/3 — below the guard.
    assert known / len(fields) < MIN_COLUMN_COVERAGE
    assert infer_schema_from_neighbours(UNKNOWN_RULE, fields, get_catalog()) is None


def test_resolver_uses_neighbours_before_a_bare_field_list(corpus):
    """End to end through the resolver: unusable SPL, no catalog row for the rule."""

    fields = _alert_fields(corpus, SMB_RULE)
    resolver = RuleSchemaResolver(None, catalog=get_catalog(), learning_enabled=True)
    payload = {
        "alert_id": "00000000-0000-0000-0000-000000000001",
        "rule_name": UNKNOWN_RULE,
        "rule": {"spl": "`some_raw_macro`"},
        "alert_fields": fields,
    }

    schema = asyncio.run(resolver.resolve(UNKNOWN_RULE, payload))

    assert schema is not None
    assert schema.derived_from == "catalog_neighbors"
    assert schema.observation_shape == "smb_write"
    assert resolver.counters["neighbours"] == 1


def test_neighbour_schema_has_donor_provenance(corpus):
    fields = _alert_fields(corpus, SMB_RULE)
    schema = infer_schema_from_neighbours(UNKNOWN_RULE, fields, get_catalog())

    assert schema is not None
    assert len(schema.donor_rule_ids) >= 1
    assert schema.derived_from == "catalog_neighbors"


def test_runtime_schema_insert_uses_seventeen_execute_arguments():
    placeholder_numbers = sorted(
        int(number)
        for number in set(
            __import__("re").findall(r"\$(\d+)", _INSERT)
        )
    )
    assert placeholder_numbers == list(range(1, 18))
    assert _INSERT.count("$17::jsonb") == 1


def test_catalog_resolution_does_not_match_content_name():
    assert "content_name" not in _SELECT
    assert "regexp_replace" not in _SELECT
    assert "rule_name IN ($1, $3)" in _SELECT


def test_resolver_keeps_the_plain_field_schema_when_nothing_resembles():
    resolver = RuleSchemaResolver(None, catalog=get_catalog(), learning_enabled=True)
    payload = {
        "alert_id": "00000000-0000-0000-0000-000000000002",
        "rule_name": UNKNOWN_RULE,
        "rule": {"spl": "`some_raw_macro`"},
        "alert_fields": {"alpha": 1, "beta": 2},
    }

    schema = asyncio.run(resolver.resolve(UNKNOWN_RULE, payload))

    assert schema is not None
    assert schema.derived_from == "alert_fields"
    assert resolver.counters["neighbours"] == 0


def test_resolver_fills_incomplete_tenant_schema_from_global_catalog_row():
    class Pool:
        async def fetch(self, *_args: Any) -> list[dict[str, Any]]:
            base = {
                "output_fields": [],
                "output_fields_known": True,
                "field_kinds": {},
                "observation_shape": "generic",
                "observation_key_columns": [],
                "key_columns_by_kind": {},
                "threat_object_types": {},
                "data_models": [],
                "source": "runtime",
                "derived_from": "alert_fields",
                "tenant_id": "tenant-1",
                "scope": "tenant",
                "role_family": None,
                "role_detail": None,
                "c2_family": None,
                "schema_hash": "0" * 64,
                "source_version": "runtime",
                "catalog_version": "runtime",
                "search_hash": None,
                "donor_rule_ids": [],
            }
            tenant = {
                **base,
                "rule_name": "ESCU - Access - Rule",
                "output_fields": ["dest", "custom_field"],
                "field_kinds": {"dest": "host"},
                "key_columns_by_kind": {"host": ["dest"]},
            }
            global_row = {
                **base,
                "rule_name": "Access",
                "output_fields": ["dest", "user"],
                "field_kinds": {"dest": "host", "user": "user"},
                "observation_shape": "account_activity",
                "observation_key_columns": ["dest", "user"],
                "key_columns_by_kind": {"host": ["dest"], "user": ["user"]},
                "source": "security_content",
                "derived_from": "content",
                "tenant_id": None,
                "scope": "global",
                "role_family": "credential_access",
                "role_detail": "lsass",
                "catalog_version": "security-content-1",
                "schema_hash": "b" * 64,
            }
            return [tenant, global_row]

    resolver = RuleSchemaResolver(Pool(), catalog=get_catalog(), learning_enabled=True)

    schema = asyncio.run(
        resolver.resolve(
            "ESCU - Access - Rule",
            {"rule_name": "ESCU - Access - Rule", "alert_fields": {}},
            tenant_id="tenant-1",
        )
    )

    assert schema is not None
    assert schema.role_family == "credential_access"
    assert schema.role_detail == "lsass"
    assert schema.observation_shape == "account_activity"
    assert schema.observation_key_columns == ("dest", "user")
    assert schema.output_fields == ("dest", "custom_field", "user")
    assert schema.schema_hash == "b" * 64
