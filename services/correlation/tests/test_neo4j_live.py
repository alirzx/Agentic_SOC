"""Opt-in integration test against a real Neo4j.

The projector's unit tests use a fake driver; these exercise the actual Cypher
against a running server. They are skipped unless ``NEO4J_URI`` is reachable and
``AISOC_CORRELATION_NEO4J_PROJECTION_ENABLED`` is not false, so a unit-only run and CI stay green.

Every node the test creates carries a random ``tenant_id`` and is deleted in a
``finally`` block, including when an assertion fails. The shared dev graph is
never touched: the projector's MERGEs are tenant-scoped.
"""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from app.core.config import settings
from app.normalizer.extract_keys import Key
from app.services.graph import GraphProjector
from app.services.observations import Observation

pytestmark = pytest.mark.asyncio


def _observation(key: str, host: str, alerts: list[str]) -> Observation:
    return Observation(
        key=key,
        alert_ids=alerts,
        hosts=[host],
        users=["administrator"],
        ips=["10.0.2.107"],
        domains=["attackrange.local"],
        techniques=["T1003.001"],
        role="credential_access:lsass",
        first_seen=datetime(2026, 11, 30, 10, 0, tzinfo=UTC),
        last_seen=datetime(2026, 11, 30, 10, 30, tzinfo=UTC),
        time_quality="first_event",
        normalizer_version=settings.normalizer_version,
    )


async def _driver() -> Any:
    pytest.importorskip("neo4j")
    from neo4j import AsyncGraphDatabase  # noqa: PLC0415 — optional dependency

    driver = AsyncGraphDatabase.driver(
        settings.neo4j_uri,
        auth=(settings.neo4j_user, settings.neo4j_password),
        connection_timeout=5,
    )
    try:
        await driver.verify_connectivity()
    except Exception as exc:  # noqa: BLE001 — no server means skip, not fail
        await driver.close()
        pytest.skip(f"Neo4j at {settings.neo4j_uri} is unreachable ({type(exc).__name__})")
    return driver


async def _counts(driver, tenant: str) -> tuple[int, int]:
    async with driver.session(database=settings.neo4j_database) as session:
        nodes = (await (await session.run(
            "MATCH (n {tenant_id: $t}) RETURN count(n) AS c", t=tenant
        )).single())["c"]
        rels = (await (await session.run(
            "MATCH (:Observation {tenant_id: $t})-[r]->() RETURN count(r) AS c", t=tenant
        )).single())["c"]
    return nodes, rels


async def test_projection_is_idempotent_and_keeps_the_observation_edges():
    if os.environ.get("AISOC_CORRELATION_NEO4J_PROJECTION_ENABLED", "false").lower() not in {"true", "1", "yes"}:
        pytest.skip("AISOC_CORRELATION_NEO4J_PROJECTION_ENABLED is off")

    driver = await _driver()
    projector = GraphProjector()
    await projector.connect()
    if not projector.enabled:
        await driver.close()
        pytest.skip("projector could not connect to Neo4j")

    tenant = str(uuid.uuid4())
    batch = [
        _observation("entity|T1003.001|one", "win-dc-live.attackrange.local", ["a-1"]),
        _observation("entity|T1003.001|two", "win-dc-live.attackrange.local", ["a-2"]),
        _observation("entity|T1649|three", "win-dc-live.attackrange.local", ["a-3"]),
    ]

    try:
        for observation in batch:
            assert await projector.upsert_observation(tenant, observation) is True
        first = await _counts(driver, tenant)

        # The MERGEs are keyed, so re-projecting the same observations must not
        # duplicate a single node or relationship.
        for observation in batch:
            assert await projector.upsert_observation(tenant, observation) is True
        second = await _counts(driver, tenant)
        assert second == first

        async with driver.session(database=settings.neo4j_database) as session:
            observations = (await (await session.run(
                "MATCH (o:Observation {tenant_id: $t}) RETURN count(o) AS c", t=tenant
            )).single())["c"]
            assert observations == len(batch)

            # The three observations share a host, so they are one 2-hop hop
            # apart in the projection the graph query would walk.
            path = await (await session.run(
                """
                MATCH p = (a:Observation {tenant_id: $t})-[*2]-(b:Observation {tenant_id: $t})
                WHERE a.observation_id <> b.observation_id
                RETURN count(p) AS c
                """,
                t=tenant,
            )).single()
            assert path["c"] > 0
            assert first[1] > 0
    finally:
        async with driver.session(database=settings.neo4j_database) as session:
            await session.run("MATCH (n {tenant_id: $t}) DETACH DELETE n", t=tenant)
        await driver.close()
        await projector.close()


async def test_process_guid_projection_is_host_scoped():
    if os.environ.get("AISOC_CORRELATION_NEO4J_PROJECTION_ENABLED", "false").lower() not in {"true", "1", "yes"}:
        pytest.skip("AISOC_CORRELATION_NEO4J_PROJECTION_ENABLED is off")

    driver = await _driver()
    projector = GraphProjector()
    await projector.connect()
    if not projector.enabled:
        await driver.close()
        pytest.skip("projector could not connect to Neo4j")

    tenant = str(uuid.uuid4())
    raw_guid = "00000000-0000-0000-0000-00000000dead"
    observations = []
    for index, host in enumerate(("win-dc-a.attackrange.local", "win-dc-b.attackrange.local")):
        observation = _observation(f"entity|guid|{index}", host, [f"guid-alert-{index}"])
        observation.process_guids = [raw_guid]
        observation.keys = [Key("process_guid", raw_guid, 3, scope=host)]
        observations.append(observation)

    try:
        for observation in observations:
            assert await projector.upsert_observation(tenant, observation) is True

        async with driver.session(database=settings.neo4j_database) as session:
            rows = await (await session.run(
                "MATCH (p:ProcessGuid {tenant_id: $t}) "
                "WHERE p.value ENDS WITH $guid "
                "RETURN p.value AS value ORDER BY value",
                t=tenant,
                guid=raw_guid,
            )).data()

        assert [row["value"] for row in rows] == [
            f"win-dc-a.attackrange.local|{raw_guid}",
            f"win-dc-b.attackrange.local|{raw_guid}",
        ]
    finally:
        async with driver.session(database=settings.neo4j_database) as session:
            await session.run("MATCH (n {tenant_id: $t}) DETACH DELETE n", t=tenant)
        await driver.close()
        await projector.close()


async def test_candidate_discovery_adds_cross_cycle_pivot_evidence():
    if os.environ.get("AISOC_CORRELATION_NEO4J_PROJECTION_ENABLED", "false").lower() not in {"true", "1", "yes"}:
        pytest.skip("AISOC_CORRELATION_NEO4J_PROJECTION_ENABLED is off")

    driver = await _driver()
    projector = GraphProjector()
    await projector.connect()
    if not projector.enabled:
        await driver.close()
        pytest.skip("projector could not connect to Neo4j")

    tenant = str(uuid.uuid4())
    left = _observation("entity|cross-cycle|left", "win-left.attackrange.local", ["a-left"])
    pivot = _observation("entity|cross-cycle|pivot", "win-left.attackrange.local", ["a-pivot"])
    pivot.ips = ["10.0.99.7"]
    right = _observation("entity|cross-cycle|right", "win-right.attackrange.local", ["a-right"])
    right.hosts = []
    right.domains = []
    right.ips = ["10.0.99.7"]

    try:
        for observation in (left, pivot, right):
            assert await projector.upsert_observation(tenant, observation) is True

        same_cycle_only = await projector.discover_candidates(
            tenant,
            [left.key, right.key],
            include_cross_cycle_pivots=False,
        )
        cross_cycle = await projector.discover_candidates(
            tenant,
            [left.key, right.key],
            include_cross_cycle_pivots=True,
        )

        pair = tuple(sorted((left.key, right.key)))
        assert pair not in same_cycle_only.pairs
        assert pair in cross_cycle.pairs
        assert any(path.pivot == pivot.key for path in cross_cycle.paths[pair])
    finally:
        async with driver.session(database=settings.neo4j_database) as session:
            await session.run("MATCH (n {tenant_id: $t}) DETACH DELETE n", t=tenant)
        await driver.close()
        await projector.close()


async def test_candidate_discovery_is_read_only_and_tenant_scoped():
    if os.environ.get("AISOC_CORRELATION_NEO4J_PROJECTION_ENABLED", "false").lower() not in {"true", "1", "yes"}:
        pytest.skip("AISOC_CORRELATION_NEO4J_PROJECTION_ENABLED is off")

    driver = await _driver()
    projector = GraphProjector()
    await projector.connect()
    if not projector.enabled:
        await driver.close()
        pytest.skip("projector could not connect to Neo4j")

    tenant = str(uuid.uuid4())
    observations = [
        _observation("entity|T1003.001|one", "win-dc-live.attackrange.local", ["a-1"]),
        _observation("entity|T1003.001|two", "win-dc-live.attackrange.local", ["a-2"]),
        _observation("entity|T1003.001|three", "win-dc-live.attackrange.local", ["a-3"]),
    ]

    try:
        for observation in observations:
            assert await projector.upsert_observation(tenant, observation) is True
        before = await _counts(driver, tenant)

        candidates = await projector.discover_candidates(
            tenant,
            [observation.key for observation in observations],
            include_cross_cycle_pivots=False,
        )
        after = await _counts(driver, tenant)

        assert before == after
        assert candidates.pairs
        assert candidates.fallback_reason is None
    finally:
        async with driver.session(database=settings.neo4j_database) as session:
            await session.run("MATCH (n {tenant_id: $t}) DETACH DELETE n", t=tenant)
        await driver.close()
        await projector.close()
