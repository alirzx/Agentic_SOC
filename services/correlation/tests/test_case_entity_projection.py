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
    migration = (root / "services/api/migrations/124_case_entity_projection.sql").read_text(encoding="utf-8")
    assert "CREATE TABLE IF NOT EXISTS case_entities" in migration
    assert "CREATE TABLE IF NOT EXISTS case_entity_alerts" in migration
    assert "CREATE TABLE IF NOT EXISTS case_entity_observations" in migration
    assert "CREATE TABLE IF NOT EXISTS case_observation_members" in migration
    assert "CREATE TABLE IF NOT EXISTS case_entity_rebuild_queue" in migration
    assert "trg_case_observation_members_observation" in migration


def test_engine_keeps_dedup_losers_in_observation_union_but_not_case_membership():
    root = Path(__file__).resolve().parents[3]
    engine = (root / "services/correlation/app/services/engine.py").read_text(encoding="utf-8")
    union_start = engine.index("alert_union =")
    union_end = engine.index("success = await safe_execute", union_start)
    alert_union = engine[union_start:union_end]
    assert "a.canonical_alert_id IS NULL" not in alert_union
    assert "a.funnel_stage IS DISTINCT FROM 'deduplicated'" not in alert_union
    assert "a.tenant_id = $1" in alert_union

    member_start = engine.index("INSERT INTO case_observation_members")
    member_end = engine.index("ON CONFLICT DO NOTHING", member_start)
    member_projection = engine[member_start:member_end]
    assert "a.canonical_alert_id IS NULL" in member_projection
    assert "a.funnel_stage IS DISTINCT FROM 'deduplicated'" in member_projection

    context_start = engine.index("    async def _load_context(")
    context_end = engine.find("\n    async def ", context_start + 1)
    context_query = engine[context_start:context_end]
    assert "AND funnel_stage IS DISTINCT FROM 'deduplicated'" not in context_query
    assert "AND canonical_alert_id IS NULL" not in context_query
    assert "funnel_stage = 'deduplicated'" in context_query
    assert "canonical_alert_id IS NOT NULL" in context_query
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
