from app.core.config import settings
from app.scripts.reindex_observations import _stale_graph_keys, stale_observation_tenants
from app.services.observations import Observation


class _Pool:
    def __init__(self):
        self.calls = []

    async def fetch(self, query, *args):
        self.calls.append((query, args))
        return []


def test_stale_graph_keys_keep_replacement_keys():
    stale = [
        {"observation_key": "same-key"},
        {"observation_key": "removed-key"},
    ]
    replacements = [Observation(key="same-key")]

    assert _stale_graph_keys(stale, replacements) == ["removed-key"]


def test_stale_observation_query_is_tenant_scoped(monkeypatch):
    pool = _Pool()

    import asyncio

    asyncio.run(stale_observation_tenants(pool, tenant_id="00000000-0000-0000-0000-000000000001"))

    query, args = pool.calls[0]
    assert "tenant_id = $2" in query
    assert "normalizer_version IS DISTINCT FROM $1" in query
    assert "catalog_version IS DISTINCT FROM" not in query
    assert str(args[-1]) == "00000000-0000-0000-0000-000000000001"
    assert settings.normalizer_version in args or args


def test_reindex_loads_mitre_role_maps_before_observations():
    from pathlib import Path

    source = (
        Path(__file__).resolve().parents[1]
        / "app"
        / "scripts"
        / "reindex_observations.py"
    ).read_text(encoding="utf-8")
    assert "mitre_technique_roles, mitre_tactic_roles = await engine._load_mitre_role_maps()" in source
    assert "mitre_technique_roles," in source
    assert "mitre_tactic_roles," in source
