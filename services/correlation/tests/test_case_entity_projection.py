"""Focused tests for typed Case entity projection and ledger safeguards."""

from pathlib import Path

from app.services.case_entity_projection import CANONICAL_ENTITY_TYPES, _normalize
from app.services.observations import Observation
from app.services.search_window import SearchWindow

ENTITY_RELATION_TYPES = {
    "host", "user", "ip", "domain", "hash", "process_guid", "process",
    "url", "file", "registry_key", "command", "user_agent", "signature",
    "email_address", "email_subject", "service", "registry_value",
    "cloud_resource", "certificate",
}


def test_entity_projection_taxonomy_covers_19_entity_relations():
    assert CANONICAL_ENTITY_TYPES == ENTITY_RELATION_TYPES
    assert len(ENTITY_RELATION_TYPES) == 19


def test_normalize_ip_host_domain_and_user():
    assert _normalize("ip", "::ffff:192.168.1.10") == ("192.168.1.10", "192.168.1.10")
    assert _normalize("host", "CAO01VW121.CAO.IR.") == ("cao01vw121.cao.ir", "cao01vw121.cao.ir")
    assert _normalize("domain", "Example.COM.") == ("example.com", "example.com")
    assert _normalize("user", "H-MahdiKhani") == ("h-mahdikhani", "h-mahdikhani")


def test_search_window_merge_unions_alert_provenance():
    left = Observation(
        key="network-flow",
        alert_ids=["a1"],
        search_windows=[
            SearchWindow(
                earliest="2026-12-04T12:50:00+03:30",
                latest="2026-12-04T13:50:00+03:30",
                alert_ids=("a1",),
            )
        ],
    )
    right = Observation(
        key="network-flow",
        alert_ids=["a2"],
        search_windows=[
            SearchWindow(
                earliest="2026-12-04T12:50:00+03:30",
                latest="2026-12-04T13:50:00+03:30",
                alert_ids=("a2",),
            )
        ],
    )

    left.merge(right)

    assert left.alert_ids == ["a1", "a2"]
    assert len(left.search_windows) == 1
    assert left.search_windows[0].alert_ids == ("a1", "a2")


def test_migration_creates_projection_tables_and_indexes():
    root = Path(__file__).resolve().parents[3]
    migration = (root / "services/api/migrations/105_case_entity_projection.sql").read_text(encoding="utf-8")
    assert "CREATE TABLE IF NOT EXISTS case_entities" in migration
    assert "CREATE TABLE IF NOT EXISTS case_entity_alerts" in migration
    assert "CREATE TABLE IF NOT EXISTS case_entity_observations" in migration
    assert "CREATE TABLE IF NOT EXISTS case_observation_members" in migration
    assert "CREATE TABLE IF NOT EXISTS case_entity_rebuild_queue" in migration
    assert "trg_case_observation_members_observation" in migration


def test_engine_filters_dedupe_losers_in_observation_union():
    root = Path(__file__).resolve().parents[3]
    engine = (root / "services/correlation/app/services/engine.py").read_text(encoding="utf-8")
    assert "a.canonical_alert_id IS NULL" in engine
    assert "a.funnel_stage IS DISTINCT FROM 'deduplicated'" in engine
    assert "reconcile_observation_membership" in engine
    assert "rebuild_case_entity_projection" in engine


def test_graph_replaces_stale_alert_and_window_links():
    root = Path(__file__).resolve().parents[3]
    graph = (root / "services/correlation/app/services/graph.py").read_text(encoding="utf-8")
    assert "_ALERT_LINK_REPLACE" in graph
    assert "NOT coalesce(a.alert_id, '') IN $alerts" in graph
    assert "_SEARCH_WINDOW_LINK_REPLACE" in graph


def test_cases_list_supports_typed_entity_filters():
    root = Path(__file__).resolve().parents[3]
    cases = (root / "services/api/app/api/v1/endpoints/cases.py").read_text(encoding="utf-8")
    assert "entity_type: str | None" in cases
    assert "entity_value: str | None" in cases
    assert "FROM case_entities ce" in cases
