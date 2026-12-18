"""Shared fixtures for the correlation engine test suite.

``fixtures/alerts_2026_11_08.json`` is the real 166-notable corpus captured from
the lab Splunk instance on 2026-11-08 (`docs/plans/case/1794160586_1975.json`),
reduced to the ``llm_payload`` field — the single source of truth the engine is
allowed to read. Keeping the real payloads (rather than hand-written minimal
dicts) is what makes these tests able to catch vendor-shape regressions.
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any

import pytest
from app.normalizer.extract_keys import ExtractedKeys, extract_keys
from app.normalizer.spl_schema import RuleSchema, derive_schema

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "alerts_2026_11_08.json"
MITRE_TACTIC_ROLE_MAP = {
    "initial-access": "supply_chain",
    "execution": "execution",
    "persistence": "persistence",
    "privilege-escalation": "privilege_escalation",
    "defense-evasion": "defense_evasion",
    "defense-impairment": "defense_evasion",
    "credential-access": "credential_access",
    "discovery": "discovery",
    "lateral-movement": "lateral_movement",
    "collection": "collection",
    "exfiltration": "exfiltration",
    "command-and-control": "command_and_control",
    "impact": "impact",
}
MITRE_TECHNIQUE_ROLE_MAP = {
    "T1068": ("privilege_escalation:msi",),
}


@pytest.fixture(scope="session")
def corpus() -> list[dict[str, Any]]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def by_rule(corpus: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for payload in corpus:
        grouped[payload["rule_name"]].append(payload)
    return dict(grouped)


def schema_for(payload: dict[str, Any]) -> RuleSchema | None:
    """The per-rule schema ``run_once`` would resolve for this alert.

    The engine asks :class:`RuleSchemaResolver` (catalog table → shipped
    artifact → the rule's own SPL → its ``alert_fields``). These tests have no
    database, so they take the same last step the resolver takes offline: derive
    the schema from the payload's own search. That keeps the pure pipeline tests
    on the production code path instead of the name-guessing fallback.
    """
    rule = payload.get("rule") if isinstance(payload.get("rule"), dict) else {}
    return derive_schema(
        str(payload.get("rule_name") or ""),
        spl=rule.get("spl"),
        alert_fields=payload.get("alert_fields"),
    )


def mitre_role_fixture() -> tuple[dict[str, tuple[str, ...]], dict[str, str]]:
    """Deterministic offline MITRE map for pure pipeline tests."""
    return MITRE_TECHNIQUE_ROLE_MAP, MITRE_TACTIC_ROLE_MAP


def extract_with_schema(payload: dict[str, Any], **kwargs: Any) -> ExtractedKeys:
    """``extract_keys`` the way the engine calls it: schema + catalog fields."""
    schema = schema_for(payload)
    identity_map = None
    if schema is not None and schema.output_fields_known and schema.has_entities:
        identity_map = schema.identity_fields()
    return extract_keys(
        payload,
        rule_schema=schema.extraction_hint() if schema else None,
        identity_map=identity_map,
        identity_map_source="catalog_fields" if identity_map else "generic_fallback",
        **kwargs,
    )
