"""Neo4j projection tests for ``GraphProjector``.

The projector is the only place the correlation engine writes to Neo4j, and it
is deliberately the least trusted part of a cycle: a graph outage must degrade
to Postgres and must never stop case creation. It also owns a subtle Cypher
shape — one statement per relationship, with an explicit ``WITH`` before each
``UNWIND`` — because a single query chaining several ``UNWIND`` clauses silently
drops the clauses after an empty list (a host-only observation would never
attach its alerts or users).

These tests drive the projector with a recording fake driver: no Bolt
connection, no Neo4j server, and every statement it would send is asserted.
"""

from __future__ import annotations

from typing import Any

import pytest
from app.normalizer.extract_keys import Key
from app.services import graph as graph_module
from app.services.graph import (
    OBSERVATION_RELATIONSHIPS,
    GraphProjector,
)
from app.services.observations import Observation


class _Result:
    def __init__(self, rows: list[dict[str, Any]] | None = None) -> None:
        self.consumed = 0
        self.rows = list(rows or [])

    async def consume(self) -> None:
        self.consumed += 1

    async def data(self) -> list[dict[str, Any]]:
        return list(self.rows)


class _Session:
    def __init__(self, driver: _Driver) -> None:
        self._driver = driver
        self.closed = False

    async def run(self, query: str, **params: Any) -> _Result:
        self._driver.calls.append((query, params))
        if self._driver.fail_on is not None and self._driver.fail_on in query:
            raise RuntimeError("graph is down")
        rows = self._driver.rows if "AS left_id" in query else []
        return _Result(rows)

    async def close(self) -> None:
        self.closed = True


class _Driver:
    def __init__(
        self,
        *,
        fail_on: str | None = None,
        rows: list[dict[str, Any]] | None = None,
    ) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.fail_on = fail_on
        self.rows = list(rows or [])
        self.sessions: list[_Session] = []

    def session(self, **_kwargs: Any) -> _Session:
        session = _Session(self)
        self.sessions.append(session)
        return session


def _projector(driver: _Driver | None = None) -> GraphProjector:
    projector = GraphProjector()
    projector._enabled = True
    projector._driver = driver or _Driver()
    return projector


def _observation(**overrides: Any) -> Observation:
    kwargs: dict[str, Any] = {
        "key": "lsass|win-dc-01|src-guid|tgt-guid|T1003.001",
        "alert_ids": ["alert-1", "alert-2"],
        "hosts": ["win-dc-01.attackrange.local"],
        "users": ["administrator"],
        "ips": ["10.0.2.107"],
        "domains": ["attackrange.local"],
        "techniques": ["T1003.001"],
        "role": "credential_access:lsass",
        "process_names": ["powershell.exe"],
        "urls": ["https://example.test/a"],
        "files": ["C:\\Windows\\Temp\\payload.bin"],
        "registry_keys": ["HKLM\\Software\\Test"],
        "commands": ["powershell -encodedcommand AAA="],
        "entity_artifacts": {
            "user_agent": ["curl/8.1"],
            "signature": ["ET TEST SIGNATURE"],
            "email_address": ["analyst@example.test"],
            "email_subject": ["urgent transfer"],
            "service": ["WinRM"],
            "registry_value": ["RunMe"],
            "cloud_resource": ["arn:aws:s3:::bucket"],
            "certificate": ["01ab02cd"],
        },
        "catalog_version": "3",
        "schema_hash": "a" * 64,
        "search_hash": "b" * 64,
    }
    kwargs.update(overrides)
    return Observation(**kwargs)


def test_projection_is_disabled_when_the_setting_is_off(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(graph_module.settings, "neo4j_projection_enabled", False)
    projector = GraphProjector()
    assert projector.enabled is False
    assert projector._driver is None


@pytest.mark.asyncio
async def test_upsert_merges_the_observation_node_and_every_relation():
    driver = _Driver()
    projector = _projector(driver)

    assert await projector.upsert_observation("tenant-1", _observation()) is True

    queries = [query for query, _params in driver.calls]
    assert len(driver.calls) >= 7, "cleanup plus observation and canonical entity relations"
    assert any("DELETE r" in query and "CONTAINS_ALERT" in query for query in queries)
    alert_query, params = next(
        (query, call_params)
        for query, call_params in driver.calls
        if "MERGE (a:Alert" in query and "MERGE (o:Observation" in query
    )
    assert "CONTAINS_ALERT" in alert_query
    for relation in (
        "OBSERVED_ON",
        "INVOLVES_USER",
        "USES_IP",
        "QUERIED_DOMAIN",
        "INVOLVES_PROCESS",
        "USES_URL",
        "TOUCHES_FILE",
        "WRITES_REGISTRY",
        "EXECUTES_COMMAND",
        "USES_USER_AGENT",
        "MATCHES_SIGNATURE",
        "INVOLVES_EMAIL",
        "MATCHES_EMAIL_SUBJECT",
        "USES_SERVICE",
        "USES_REGISTRY_VALUE",
        "TARGETS_CLOUD_RESOURCE",
        "USES_CERTIFICATE",
    ):
        assert any(relation in query for query in queries), relation

    assert params["tenant"] == "tenant-1"
    assert "entity_artifacts" not in alert_query
    assert params["observation_id"] == _observation().key
    assert params["alerts"] == ["alert-1", "alert-2"]
    assert params["techniques"] == ["T1003.001"]
    assert params["role"] == "credential_access:lsass"
    assert params["catalog_version"] == "3"
    assert params["schema_hash"] == "a" * 64
    assert params["search_hash"] == "b" * 64

    # The entity statements carry only the values of their own relation.
    relation_params = [params for _query, params in driver.calls if "values" in params]
    assert any(params["values"] == ["win-dc-01.attackrange.local"] for params in relation_params)
    assert any(params["values"] == ["10.0.2.107"] for params in relation_params)
    assert all(session.closed for session in driver.sessions)


@pytest.mark.asyncio
async def test_process_guid_projection_preserves_host_scope():
    driver = _Driver()
    projector = _projector(driver)
    observation = _observation(
        process_guids=["00000000-0000-0000-0000-00000000dead"],
        keys=[
            Key(
                "process_guid",
                "00000000-0000-0000-0000-00000000dead",
                3,
                scope="win-dc-01.attackrange.local",
            )
        ],
    )

    assert await projector.upsert_observation("tenant-1", observation) is True

    process_call_index, process_call = next(
        (index, params)
        for index, (query, params) in enumerate(driver.calls)
        if "INVOKES_PROCESS" in query and "UNWIND $values" in query
    )
    legacy_cleanup_index = next(
        index
        for index, (query, _params) in enumerate(driver.calls)
        if "DELETE r" in query and "INVOKES_PROCESS" in query
    )
    assert process_call_index < legacy_cleanup_index
    assert process_call["values"] == [
        "win-dc-01.attackrange.local|00000000-0000-0000-0000-00000000dead"
    ]


@pytest.mark.asyncio
async def test_host_local_entity_projection_preserves_host_scope():
    driver = _Driver()
    projector = _projector(driver)
    scoped_values = {
        "process_name": "host-a.example|powershell.exe",
        "file": r"host-a.example|c:\temp\payload.dll",
        "registry": r"host-a.example|hklm\software\test",
        "command": "host-a.example|powershell.exe -encodedcommand aaa=",
        "service": "host-a.example|winrm",
        "registry_value": "host-a.example|runme",
    }
    observation = _observation(
        process_names=["powershell.exe"],
        files=[r"c:\temp\payload.dll"],
        registry_keys=[r"hklm\software\test"],
        commands=["powershell.exe -encodedcommand aaa="],
        entity_artifacts={
            "service": ["winrm"],
            "registry_value": ["runme"],
        },
        keys=[
            Key(kind, value.split("|", 1)[1], 2, scope="host-a.example")
            for kind, value in scoped_values.items()
        ],
    )

    assert await projector.upsert_observation("tenant-1", observation) is True

    calls_by_relation = {
        relation: params
        for query, params in driver.calls
        for relation in (
            "INVOLVES_PROCESS",
            "TOUCHES_FILE",
            "WRITES_REGISTRY",
            "EXECUTES_COMMAND",
            "USES_SERVICE",
            "USES_REGISTRY_VALUE",
        )
        if relation in query and "values" in params
    }
    assert calls_by_relation["INVOLVES_PROCESS"]["values"] == [scoped_values["process_name"]]
    assert calls_by_relation["TOUCHES_FILE"]["values"] == [scoped_values["file"]]
    assert calls_by_relation["WRITES_REGISTRY"]["values"] == [scoped_values["registry"]]
    assert calls_by_relation["EXECUTES_COMMAND"]["values"] == [scoped_values["command"]]
    assert calls_by_relation["USES_SERVICE"]["values"] == [scoped_values["service"]]
    assert calls_by_relation["USES_REGISTRY_VALUE"]["values"] == [scoped_values["registry_value"]]


@pytest.mark.asyncio
async def test_discover_candidates_returns_tenant_scoped_typed_paths_only():
    rows = [
        {
            "left_id": "left",
            "right_id": "right",
            "pivot_id": "pivot",
            "left_relation": "INVOKES_PROCESS",
            "left_entity": "host-1|guid-1",
            "right_relation": "MATCHES_HASH",
            "right_entity": "sha256:abc",
            "left_version": "2.1.0",
            "right_version": "2.1.0",
            "pivot_version": "2.1.0",
        }
    ]
    driver = _Driver(rows=rows)
    projector = _projector(driver)

    candidate_set = await projector.discover_candidates(
        "tenant-1",
        ["left", "right"],
        include_cross_cycle_pivots=True,
    )

    assert candidate_set.pairs == {("left", "right")}
    assert candidate_set.paths[("left", "right")][0].pivot == "pivot"
    query, params = driver.calls[0]
    assert params["tenant"] == "tenant-1"
    assert params["current_keys"] == ["left", "right"]
    assert params["include_cross_cycle"] is True
    assert "coalesce(left.is_canonical, true) = true" in query
    assert "coalesce(pivot.is_canonical, true) = true" in query
    assert "coalesce(right.is_canonical, true) = true" in query
    assert "tenant_id: $tenant" in query
    assert "ORDER BY" in query
    assert query.index("count(DISTINCT degree_node) AS left_degree") < query.index(
        "MATCH (pivot:Observation"
    )
    assert query.index("count(DISTINCT degree_node) AS right_degree") < query.index(
        "MATCH (right:Observation"
    )
    assert not any(word in query for word in ("CREATE", "MERGE", "SET", "DELETE"))


@pytest.mark.asyncio
async def test_discover_candidates_failure_is_fail_soft():
    driver = _Driver(fail_on="AS left_id")
    projector = _projector(driver)

    candidate_set = await projector.discover_candidates(
        "tenant-1",
        ["left", "right"],
        include_cross_cycle_pivots=False,
    )

    assert candidate_set.pairs == set()
    assert candidate_set.fallback_reason == "read_error"
    assert all(session.closed for session in driver.sessions)


@pytest.mark.asyncio
async def test_disabled_projector_does_not_read_candidates():
    driver = _Driver()
    projector = GraphProjector()
    projector._driver = driver
    projector._enabled = False

    candidate_set = await projector.discover_candidates(
        "tenant-1",
        ["left", "right"],
        include_cross_cycle_pivots=False,
    )

    assert candidate_set.fallback_reason == "graph_unavailable"
    assert driver.calls == []


@pytest.mark.asyncio
async def test_empty_entity_lists_do_not_skip_the_alert_merge():
    """One statement per relation: an empty host list cannot swallow the rest."""

    driver = _Driver()
    projector = _projector(driver)

    await projector.upsert_observation(
        "tenant-1",
        _observation(
            hosts=[], users=[], ips=[], domains=[], hashes=[],
            process_guids=[], process_names=[], urls=[], files=[],
            registry_keys=[], commands=[], entity_artifacts={},
        ),
    )

    assert len(driver.calls) == 3
    assert any("MERGE (a:Alert" in query for query, _params in driver.calls)
    assert any("CONTAINS_ALERT" in query for query, _params in driver.calls)


@pytest.mark.asyncio
async def test_a_graph_failure_is_swallowed_and_counted_once_per_cycle():
    """A graph outage is logged and skipped; it never propagates to the caller."""

    driver = _Driver(fail_on="Observation")
    projector = _projector(driver)

    assert await projector.upsert_observation("tenant-1", _observation()) is False
    assert projector._fail_count == 1
    assert all(session.closed for session in driver.sessions), "the session is always closed"

    # A successful write resets the counter so the log stays a failure *streak*.
    driver.fail_on = None
    assert await projector.upsert_observation("tenant-1", _observation()) is True
    assert projector._fail_count == 0


@pytest.mark.asyncio
async def test_attach_witness_links_adds_loser_alert_ids_to_winner_observations():
    driver = _Driver()
    projector = _projector(driver)

    assert await projector.attach_witness_links(
        "tenant-1",
        {"winner-1": ["loser-1", "loser-2"]},
    ) is True

    assert len(driver.calls) == 1
    assert "CONTAINS_ALERT" in driver.calls[0][0]
    assert "UNWIND $losers AS loser_id" in driver.calls[0][0]
    assert driver.calls[0][1] == {
        "tenant": "tenant-1",
        "winner": "winner-1",
        "losers": ["loser-1", "loser-2"],
    }
    assert all(session.closed for session in driver.sessions)


@pytest.mark.asyncio
async def test_remove_observation_keys_is_tenant_scoped():
    driver = _Driver()
    projector = _projector(driver)

    assert await projector.remove_observation_keys(
        "tenant-1",
        ["old-a", "old-b"],
    ) is True

    assert len(driver.calls) == 1
    query, params = driver.calls[0]
    assert "DETACH DELETE o" in query
    assert "tenant_id: $tenant" in query
    assert params == {
        "tenant": "tenant-1",
        "observation_keys": ["old-a", "old-b"],
    }


@pytest.mark.asyncio
async def test_remove_alert_links_detaches_losers_and_orphan_observations():
    driver = _Driver()
    projector = _projector(driver)

    assert await projector.remove_alert_links(
        "tenant-1",
        ["loser-1", "loser-2"],
    ) is True

    assert len(driver.calls) == 3
    assert "DELETE r" in driver.calls[0][0]
    assert "a.alert_id IN $alerts" in driver.calls[0][0]
    assert driver.calls[0][1] == {
        "tenant": "tenant-1",
        "alerts": ["loser-1", "loser-2"],
    }
    assert "DETACH DELETE o" in driver.calls[1][0]
    assert "DETACH DELETE a" in driver.calls[2][0]
    assert "NOT (a)-[:CONTAINS_ALERT]->(:Observation)" in driver.calls[2][0]
    assert all(session.closed for session in driver.sessions)


@pytest.mark.asyncio
async def test_disabled_projector_reports_false_without_touching_the_driver():
    driver = _Driver()
    projector = GraphProjector()
    projector._driver = driver
    projector._enabled = False

    assert projector.enabled is False
    assert await projector.upsert_observation("tenant-1", _observation()) is False
    assert driver.calls == []


def test_relationship_map_covers_every_edge_the_layer_owns():
    """The 512-char key migration re-points exactly these edges."""

    assert OBSERVATION_RELATIONSHIPS == {
        "CONTAINS_ALERT": ("Alert", "alert_id"),
        "OBSERVED_ON": ("Host", "name"),
        "INVOLVES_USER": ("User", "name"),
        "USES_IP": ("IP", "address"),
        "QUERIED_DOMAIN": ("Domain", "name"),
        "MATCHES_HASH": ("Hash", "value"),
        "INVOKES_PROCESS": ("ProcessGuid", "value"),
        "INVOLVES_PROCESS": ("Process", "name"),
        "USES_URL": ("URL", "value"),
        "TOUCHES_FILE": ("File", "path"),
        "WRITES_REGISTRY": ("RegistryKey", "path"),
        "EXECUTES_COMMAND": ("Command", "value"),
        "USES_USER_AGENT": ("UserAgent", "value"),
        "MATCHES_SIGNATURE": ("Signature", "value"),
        "INVOLVES_EMAIL": ("EmailAddress", "address"),
        "MATCHES_EMAIL_SUBJECT": ("EmailSubject", "value"),
        "USES_SERVICE": ("Service", "name"),
        "USES_REGISTRY_VALUE": ("RegistryValue", "value"),
        "TARGETS_CLOUD_RESOURCE": ("CloudResource", "value"),
        "USES_CERTIFICATE": ("Certificate", "value"),
    }


def test_candidate_relations_are_complete_but_strong_relations_stay_narrow():
    assert set(graph_module._CANDIDATE_RELATIONS) == set(OBSERVATION_RELATIONSHIPS) - {
        "CONTAINS_ALERT"
    }
    assert set(graph_module._STRONG_CANDIDATE_RELATIONS) == {
        "USES_IP",
        "MATCHES_HASH",
        "INVOKES_PROCESS",
    }
