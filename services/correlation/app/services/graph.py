"""Neo4j projection for observations (doc §6).

The Go ingest service owns the canonical ``(:Alert)``/``(:Host)``/``(:User)``
projection of the attack graph; Python has always been read-only there. This
projector performs a narrow, idempotent projection of the Observation layer.
It replaces correlation-owned ``CONTAINS_ALERT`` and SearchWindow edges so a
rebuilt Observation cannot retain stale links, while leaving ingest-owned alert
and entity nodes intact:

    (:Observation)-[:CONTAINS_ALERT]->(:Alert)
    (:Observation)-[:OBSERVED_ON]->(:Host)
    (:Observation)-[:INVOLVES_USER]->(:User)
    (:Observation)-[:USES_IP]->(:IP)
    (:Observation)-[:QUERIED_DOMAIN]->(:Domain)

Everything is best-effort. If the driver is unavailable or the graph is down,
the engine keeps working from Postgres — a graph outage must never stop case
creation, and must never be silently reported as "correlated in the graph".
"""

from __future__ import annotations

import asyncio
from typing import Any

import structlog

from app.core.config import settings
from app.services.candidates import CandidateSet
from app.services.observations import Observation

logger = structlog.get_logger()

_ALERT_MERGE = """
UNWIND $alerts AS aid
MERGE (a:Alert {tenant_id: $tenant, alert_id: aid})
  ON CREATE SET a.created_at = datetime()
MERGE (o:Observation {tenant_id: $tenant, observation_id: $observation_id})
  SET o.is_canonical = true,
      o.key = $key,
      o.role = $role,
      o.techniques = $techniques,
      o.hosts = $hosts,
      o.users = $users,
      o.ips = $ips,
      o.domains = $domains,
      o.process_names = $process_names,
      o.urls = $urls,
      o.files = $files,
      o.registry_keys = $registry_keys,
      o.commands = $commands,
      o.catalog_version = $catalog_version,
      o.schema_hash = $schema_hash,
      o.search_hash = $search_hash,
      o.role_family = $role_family,
      o.role_detail = $role_detail,
      o.c2_family = $c2_family,
      o.first_seen = $first_seen,
      o.last_seen = $last_seen,
      o.time_quality = $time_quality,
      o.normalizer_version = $normalizer_version,
      o.updated_at = datetime()
MERGE (o)-[:CONTAINS_ALERT]->(a)
"""

_ALERT_LINK_REPLACE = """
MATCH (o:Observation {tenant_id: $tenant, observation_id: $observation_id})
      -[r:CONTAINS_ALERT]->(a:Alert {tenant_id: $tenant})
WHERE size($alerts) = 0 OR NOT coalesce(a.alert_id, '') IN $alerts
DELETE r
"""

_SEARCH_WINDOW_LINK_REPLACE = """
MATCH (o:Observation {tenant_id: $tenant, observation_id: $observation_id})
      -[r:EVALUATED_IN]->(:SearchWindow {tenant_id: $tenant})
DELETE r
"""

_SEARCH_WINDOW_MERGE = """
MERGE (w:SearchWindow {
    tenant_id: $tenant,
    window_id: $window_id
})
SET w.earliest = $earliest,
    w.latest = $latest,
    w.search_time = $search_time,
    w.configured_earliest = $configured_earliest,
    w.configured_latest = $configured_latest,
    w.source = $source,
    w.rule_id = $rule_id,
    w.rule_name = $rule_name,
    w.duration_seconds = $duration_seconds,
    w.quality = $quality,
    w.specificity = $specificity,
    w.normalizer_version = $normalizer_version,
    w.alert_ids = $alert_ids,
    w.score_contribution = 0,
    w.updated_at = datetime()
WITH w
MATCH (o:Observation {
    tenant_id: $tenant,
    observation_id: $observation_id
})
MERGE (o)-[:EVALUATED_IN]->(w)
"""

# One statement per relation. A single query chaining several UNWINDs is a
# trap: an empty list consumes the rest of the clause, so a host-only
# observation would silently never attach its alerts or users. MERGE also needs
# an explicit WITH before UNWIND.
_ENTITY_MERGE = {
    "OBSERVED_ON": (
        "Host",
        "name",
        """
        MERGE (o:Observation {tenant_id: $tenant, observation_id: $observation_id})
        WITH o
        UNWIND $values AS value
          MERGE (n:Host {tenant_id: $tenant, name: value})
          MERGE (o)-[:OBSERVED_ON]->(n)
        """,
    ),
    "INVOLVES_USER": (
        "User",
        "name",
        """
        MERGE (o:Observation {tenant_id: $tenant, observation_id: $observation_id})
        WITH o
        UNWIND $values AS value
          MERGE (n:User {tenant_id: $tenant, name: value})
          MERGE (o)-[:INVOLVES_USER]->(n)
        """,
    ),
    "USES_IP": (
        "IP",
        "address",
        """
        MERGE (o:Observation {tenant_id: $tenant, observation_id: $observation_id})
        WITH o
        UNWIND $values AS value
          MERGE (n:IP {tenant_id: $tenant, address: value})
          MERGE (o)-[:USES_IP]->(n)
        """,
    ),
    "QUERIED_DOMAIN": (
        "Domain",
        "name",
        """
        MERGE (o:Observation {tenant_id: $tenant, observation_id: $observation_id})
        WITH o
        UNWIND $values AS value
          MERGE (n:Domain {tenant_id: $tenant, name: value})
          MERGE (o)-[:QUERIED_DOMAIN]->(n)
        """,
    ),
    "MATCHES_HASH": (
        "Hash",
        "value",
        """
        MERGE (o:Observation {tenant_id: $tenant, observation_id: $observation_id})
        WITH o
        UNWIND $values AS value
          MERGE (n:Hash {tenant_id: $tenant, value: value})
          MERGE (o)-[:MATCHES_HASH]->(n)
        """,
    ),
    "INVOKES_PROCESS": (
        "ProcessGuid",
        "value",
        """
        MERGE (o:Observation {tenant_id: $tenant, observation_id: $observation_id})
        WITH o
        UNWIND $values AS value
          MERGE (n:ProcessGuid {tenant_id: $tenant, value: value})
          MERGE (o)-[:INVOKES_PROCESS]->(n)
        """,
    ),
    "INVOLVES_PROCESS": (
        "Process",
        "name",
        """
        MERGE (o:Observation {tenant_id: $tenant, observation_id: $observation_id})
        WITH o
        UNWIND $values AS value
          MERGE (n:Process {tenant_id: $tenant, name: value})
          MERGE (o)-[:INVOLVES_PROCESS]->(n)
        """,
    ),
    "USES_URL": (
        "URL",
        "value",
        """
        MERGE (o:Observation {tenant_id: $tenant, observation_id: $observation_id})
        WITH o
        UNWIND $values AS value
          MERGE (n:URL {tenant_id: $tenant, value: value})
          MERGE (o)-[:USES_URL]->(n)
        """,
    ),
    "TOUCHES_FILE": (
        "File",
        "path",
        """
        MERGE (o:Observation {tenant_id: $tenant, observation_id: $observation_id})
        WITH o
        UNWIND $values AS value
          MERGE (n:File {tenant_id: $tenant, path: value})
          MERGE (o)-[:TOUCHES_FILE]->(n)
        """,
    ),
    "WRITES_REGISTRY": (
        "RegistryKey",
        "path",
        """
        MERGE (o:Observation {tenant_id: $tenant, observation_id: $observation_id})
        WITH o
        UNWIND $values AS value
          MERGE (n:RegistryKey {tenant_id: $tenant, path: value})
          MERGE (o)-[:WRITES_REGISTRY]->(n)
        """,
    ),
    "EXECUTES_COMMAND": (
        "Command",
        "value",
        """
        MERGE (o:Observation {tenant_id: $tenant, observation_id: $observation_id})
        WITH o
        UNWIND $values AS value
          MERGE (n:Command {tenant_id: $tenant, value: value})
          MERGE (o)-[:EXECUTES_COMMAND]->(n)
        """,
    ),
    "USES_USER_AGENT": (
        "UserAgent",
        "value",
        """
        MERGE (o:Observation {tenant_id: $tenant, observation_id: $observation_id})
        WITH o
        UNWIND $values AS value
          MERGE (n:UserAgent {tenant_id: $tenant, value: value})
          MERGE (o)-[:USES_USER_AGENT]->(n)
        """,
    ),
    "MATCHES_SIGNATURE": (
        "Signature",
        "value",
        """
        MERGE (o:Observation {tenant_id: $tenant, observation_id: $observation_id})
        WITH o
        UNWIND $values AS value
          MERGE (n:Signature {tenant_id: $tenant, value: value})
          MERGE (o)-[:MATCHES_SIGNATURE]->(n)
        """,
    ),
    "INVOLVES_EMAIL": (
        "EmailAddress",
        "address",
        """
        MERGE (o:Observation {tenant_id: $tenant, observation_id: $observation_id})
        WITH o
        UNWIND $values AS value
          MERGE (n:EmailAddress {tenant_id: $tenant, address: value})
          MERGE (o)-[:INVOLVES_EMAIL]->(n)
        """,
    ),
    "MATCHES_EMAIL_SUBJECT": (
        "EmailSubject",
        "value",
        """
        MERGE (o:Observation {tenant_id: $tenant, observation_id: $observation_id})
        WITH o
        UNWIND $values AS value
          MERGE (n:EmailSubject {tenant_id: $tenant, value: value})
          MERGE (o)-[:MATCHES_EMAIL_SUBJECT]->(n)
        """,
    ),
    "USES_SERVICE": (
        "Service",
        "name",
        """
        MERGE (o:Observation {tenant_id: $tenant, observation_id: $observation_id})
        WITH o
        UNWIND $values AS value
          MERGE (n:Service {tenant_id: $tenant, name: value})
          MERGE (o)-[:USES_SERVICE]->(n)
        """,
    ),
    "USES_REGISTRY_VALUE": (
        "RegistryValue",
        "value",
        """
        MERGE (o:Observation {tenant_id: $tenant, observation_id: $observation_id})
        WITH o
        UNWIND $values AS value
          MERGE (n:RegistryValue {tenant_id: $tenant, value: value})
          MERGE (o)-[:USES_REGISTRY_VALUE]->(n)
        """,
    ),
    "TARGETS_CLOUD_RESOURCE": (
        "CloudResource",
        "value",
        """
        MERGE (o:Observation {tenant_id: $tenant, observation_id: $observation_id})
        WITH o
        UNWIND $values AS value
          MERGE (n:CloudResource {tenant_id: $tenant, value: value})
          MERGE (o)-[:TARGETS_CLOUD_RESOURCE]->(n)
        """,
    ),
    "USES_CERTIFICATE": (
        "Certificate",
        "value",
        """
        MERGE (o:Observation {tenant_id: $tenant, observation_id: $observation_id})
        WITH o
        UNWIND $values AS value
          MERGE (n:Certificate {tenant_id: $tenant, value: value})
          MERGE (o)-[:USES_CERTIFICATE]->(n)
        """,
    ),
}

_ARTIFACT_RELATIONS = {
    "user_agent": "USES_USER_AGENT",
    "signature": "MATCHES_SIGNATURE",
    "email_address": "INVOLVES_EMAIL",
    "email_subject": "MATCHES_EMAIL_SUBJECT",
    "service": "USES_SERVICE",
    "registry_value": "USES_REGISTRY_VALUE",
    "cloud_resource": "TARGETS_CLOUD_RESOURCE",
    "certificate": "USES_CERTIFICATE",
}

#: Every relationship type the ``(:Observation)`` layer owns, mapped to the
#: label + key property of the node on the other side. The 512-char key
#: migration (``app/scripts/merge_truncated_observations.py``) has to re-point
#: exactly these edges, so they live in one place instead of being restated.
OBSERVATION_RELATIONSHIPS: dict[str, tuple[str, str]] = {
    "CONTAINS_ALERT": ("Alert", "alert_id"),
    **{rel: (label, prop) for rel, (label, prop, _cypher) in _ENTITY_MERGE.items()},
}

_CANDIDATE_QUERY = """
UNWIND $current_keys AS left_id
MATCH (left:Observation {tenant_id: $tenant, observation_id: left_id})
      -[left_arm]->(left_entity {tenant_id: $tenant})
WHERE coalesce(left.is_canonical, true) = true
  AND left.time_quality = 'first_event'
  AND type(left_arm) IN $candidate_relations
  AND (type(left_arm) <> 'INVOKES_PROCESS' OR coalesce(left_entity.value, '') CONTAINS '|')
CALL {
  WITH left_entity
  MATCH (degree_node:Observation {tenant_id: $tenant})-->(left_entity)
  RETURN count(DISTINCT degree_node) AS left_degree
}
WITH left, left_arm, left_entity, left_degree
WHERE type(left_arm) IN $strong_relations OR left_degree <= $max_hub_degree
MATCH (pivot:Observation {tenant_id: $tenant})-[pivot_left]->(left_entity)
WHERE coalesce(pivot.is_canonical, true) = true
  AND pivot.observation_id <> left.observation_id
  AND pivot.time_quality = 'first_event'
  AND ($include_cross_cycle OR pivot.observation_id IN $current_keys)
  AND type(pivot_left) = type(left_arm)
MATCH (pivot)-[pivot_right]->(right_entity {tenant_id: $tenant})
WHERE type(pivot_right) IN $candidate_relations
  AND (type(pivot_right) <> 'INVOKES_PROCESS' OR coalesce(right_entity.value, '') CONTAINS '|')
CALL {
  WITH right_entity
  MATCH (degree_node:Observation {tenant_id: $tenant})-->(right_entity)
  RETURN count(DISTINCT degree_node) AS right_degree
}
WITH left, left_arm, left_entity, left_degree,
     pivot, pivot_right, right_entity, right_degree
WHERE type(pivot_right) IN $strong_relations OR right_degree <= $max_hub_degree
MATCH (right:Observation {tenant_id: $tenant})-[right_arm]->(right_entity)
WHERE coalesce(right.is_canonical, true) = true
  AND right.observation_id IN $current_keys
  AND left.observation_id < right.observation_id
  AND right.observation_id <> pivot.observation_id
  AND right.time_quality = 'first_event'
  AND type(right_arm) = type(pivot_right)
WITH left, right, pivot, left_entity, right_entity,
     type(left_arm) AS left_relation,
     type(pivot_right) AS right_relation
WHERE left_relation <> right_relation OR left_entity <> right_entity
RETURN left.observation_id AS left_id,
       right.observation_id AS right_id,
       pivot.observation_id AS pivot_id,
       left_relation,
       coalesce(left_entity.name, left_entity.address, left_entity.value) AS left_entity,
       right_relation,
       coalesce(right_entity.name, right_entity.address, right_entity.value) AS right_entity,
       left.normalizer_version AS left_version,
       right.normalizer_version AS right_version,
       pivot.normalizer_version AS pivot_version,
       left.first_seen AS left_first_seen,
       right.first_seen AS right_first_seen,
       pivot.first_seen AS pivot_first_seen
ORDER BY left_id, right_id, pivot_id, left_relation, right_relation
LIMIT $limit_plus_one
"""

_LEGACY_PROCESS_LINK_DELETE = """
MATCH (o:Observation {tenant_id: $tenant, observation_id: $observation_id})
      -[r:INVOKES_PROCESS]->(p:ProcessGuid {tenant_id: $tenant})
WHERE NOT coalesce(p.value, '') CONTAINS '|'
DELETE r
"""

_CANDIDATE_RELATIONS = tuple(_ENTITY_MERGE)
_STRONG_CANDIDATE_RELATIONS = ("USES_IP", "MATCHES_HASH", "INVOKES_PROCESS")
_HOST_LOCAL_ENTITY_KINDS = frozenset(
    {
        "process_guid",
        "process_name",
        "file",
        "registry",
        "command",
        "service",
        "registry_value",
    }
)


def _host_scoped_values(observation: Observation, kind: str, fallback: list[str]) -> list[str]:
    if kind not in _HOST_LOCAL_ENTITY_KINDS:
        return list(fallback)
    scoped = sorted(
        {
            key.token.partition(":")[2]
            for key in observation.keys
            if key.kind == kind and key.scope
        }
    )
    return scoped or list(fallback)


class GraphProjector:
    """Optional Neo4j writer for observation nodes."""

    def __init__(self) -> None:
        self._driver: Any = None
        self._enabled = bool(settings.neo4j_projection_enabled)
        self._fail_count = 0  # consecutive write failures; reset on success

    @property
    def enabled(self) -> bool:
        return self._enabled and self._driver is not None

    async def connect(self) -> None:
        if not self._enabled:
            logger.info("graph.disabled", reason="AISOC_CORRELATION_NEO4J_PROJECTION_ENABLED=false")
            return
        try:
            from neo4j import AsyncGraphDatabase  # noqa: PLC0415 — optional dependency
        except ImportError:
            self._enabled = False
            logger.warning("graph.disabled", reason="neo4j driver not installed")
            return
        try:
            self._driver = AsyncGraphDatabase.driver(
                settings.neo4j_uri,
                auth=(settings.neo4j_user, settings.neo4j_password),
                # Connection pool settings to prevent buffer overflow issues
                max_connection_pool_size=50,
                connection_timeout=30.0,
                max_transaction_retry_time=30.0,
                encrypted=False,
            )
            try:
                await self._driver.verify_connectivity()
                logger.info("graph.connected", uri=settings.neo4j_uri)
            except Exception as verify_exc:
                logger.warning("graph.verify_connectivity_failed", error=str(verify_exc)[:200])
                # Don't disable, keep trying
        except Exception as exc:  # noqa: BLE001 — graph is optional
            self._enabled = False
            self._driver = None
            logger.warning("graph.unavailable", uri=settings.neo4j_uri, error=str(exc)[:200])

    async def attach_witness_links(
        self,
        tenant_id: str,
        winner_to_losers: dict[str, list[str]],
    ) -> bool:
        """Attach dedup losers as witnesses to canonical winner observations."""
        if not self.enabled or not winner_to_losers:
            return False
        try:
            session = self._driver.session(database=settings.neo4j_database)
            try:
                for winner_id, loser_ids in winner_to_losers.items():
                    result = await session.run(
                        """
                        MATCH (o:Observation {tenant_id: $tenant})-[:CONTAINS_ALERT]->
                              (w:Alert {tenant_id: $tenant, alert_id: $winner})
                        WITH o
                        UNWIND $losers AS loser_id
                        MERGE (a:Alert {tenant_id: $tenant, alert_id: loser_id})
                        MERGE (o)-[:CONTAINS_ALERT]->(a)
                        """,
                        tenant=str(tenant_id),
                        winner=winner_id,
                        losers=list(loser_ids),
                    )
                    await result.consume()
                self._fail_count = 0
                return True
            finally:
                await session.close()
        except Exception as exc:  # noqa: BLE001 — graph is optional
            self._fail_count += 1
            logger.warning(
                "graph.attach_witness_links_failed",
                tenant=tenant_id,
                winner_count=len(winner_to_losers),
                error=str(exc)[:200],
            )
            return False

    async def remove_alert_links(self, tenant_id: str, alert_ids: list[str]) -> bool:
        """Remove hidden loser alert links and orphan loser-only observations."""
        if not self.enabled or not alert_ids:
            return False
        try:
            session = self._driver.session(database=settings.neo4j_database)
            try:
                result = await session.run(
                    """
                    MATCH (o:Observation {tenant_id: $tenant})-[r:CONTAINS_ALERT]->
                          (a:Alert {tenant_id: $tenant})
                    WHERE a.alert_id IN $alerts
                    DELETE r
                    """,
                    tenant=str(tenant_id),
                    alerts=list(alert_ids),
                )
                await result.consume()

                result = await session.run(
                    """
                    MATCH (o:Observation {tenant_id: $tenant})
                    WHERE NOT (o)-[:CONTAINS_ALERT]->(:Alert)
                    DETACH DELETE o
                    """,
                    tenant=str(tenant_id),
                )
                await result.consume()

                result = await session.run(
                    """
                    MATCH (a:Alert {tenant_id: $tenant})
                    WHERE a.alert_id IN $alerts
                      AND NOT (a)-[:CONTAINS_ALERT]->(:Observation)
                    DETACH DELETE a
                    """,
                    tenant=str(tenant_id),
                    alerts=list(alert_ids),
                )
                await result.consume()
                self._fail_count = 0
                return True
            finally:
                await session.close()
        except Exception as exc:  # noqa: BLE001 — graph is optional
            self._fail_count += 1
            logger.warning(
                "graph.remove_alert_links_failed",
                tenant=tenant_id,
                alert_count=len(alert_ids),
                error=str(exc)[:200],
            )
            return False

    async def close(self) -> None:
        if self._driver is not None:
            try:
                # Close with timeout to prevent hangs during shutdown
                await asyncio.wait_for(self._driver.close(), timeout=5.0)
                logger.info("graph.driver_closed")
            except TimeoutError:
                logger.warning("graph.driver_close_timeout")
                # Don't raise - let shutdown continue
            except Exception as exc:  # noqa: BLE001
                logger.warning("graph.driver_close_error", error=str(exc)[:100])
            finally:
                self._driver = None

    async def remove_observation_keys(self, tenant_id: str, observation_keys: list[str]) -> bool:
        """Delete only correlation-owned Observation nodes from one tenant."""
        if not self.enabled or not observation_keys:
            return False
        session = self._driver.session(database=settings.neo4j_database)
        try:
            result = await session.run(
                """
                MATCH (o:Observation {tenant_id: $tenant})
                WHERE o.observation_id IN $observation_keys
                DETACH DELETE o
                """,
                tenant=str(tenant_id),
                observation_keys=sorted(set(observation_keys)),
            )
            await result.consume()
            return True
        except Exception as exc:  # noqa: BLE001 — graph cleanup is optional
            logger.warning(
                "graph.remove_observation_keys_failed",
                tenant=str(tenant_id),
                observation_count=len(observation_keys),
                error=str(exc)[:200],
            )
            return False
        finally:
            try:
                await session.close()
            except Exception as close_exc:  # noqa: BLE001
                logger.warning("graph.session_close_failed", error=str(close_exc)[:100])

    async def discover_candidates(
        self,
        tenant_id: str,
        observation_keys: list[str],
        *,
        include_cross_cycle_pivots: bool,
    ) -> CandidateSet:
        """Read bounded typed paths without mutating Neo4j or creating Cases."""
        if not self.enabled or not observation_keys:
            return CandidateSet.empty(fallback_reason="graph_unavailable")

        current_keys = sorted(set(observation_keys))
        max_results = max(1, int(settings.neo4j_candidate_max_results))
        session = self._driver.session(database=settings.neo4j_database)
        try:
            async def _read_rows() -> list[dict[str, Any]]:
                result = await session.run(
                    _CANDIDATE_QUERY,
                    tenant=str(tenant_id),
                    current_keys=current_keys,
                    include_cross_cycle=bool(include_cross_cycle_pivots),
                    candidate_relations=list(_CANDIDATE_RELATIONS),
                    strong_relations=list(_STRONG_CANDIDATE_RELATIONS),
                    max_hub_degree=int(settings.neo4j_candidate_max_hub_degree),
                    limit_plus_one=max_results + 1,
                )
                return await result.data()

            rows = await asyncio.wait_for(
                _read_rows(),
                timeout=float(settings.neo4j_candidate_timeout_seconds),
            )
            truncated = len(rows) > max_results
            return CandidateSet.from_neo4j_rows(rows[:max_results], truncated=truncated)
        except TimeoutError:
            logger.warning(
                "graph.candidate_timeout",
                tenant=str(tenant_id),
                timeout=float(settings.neo4j_candidate_timeout_seconds),
            )
            return CandidateSet.empty(fallback_reason="timeout")
        except Exception as exc:  # noqa: BLE001 — candidate enrichment is optional
            logger.warning(
                "graph.candidate_read_failed",
                tenant=str(tenant_id),
                error=str(exc)[:200],
            )
            return CandidateSet.empty(fallback_reason="read_error")
        finally:
            try:
                await session.close()
            except Exception as close_exc:  # noqa: BLE001
                logger.warning("graph.session_close_failed", error=str(close_exc)[:100])

    async def upsert_observation(self, tenant_id: str, observation: Observation) -> bool:
        """Merge one observation + its alert links + entity edges."""
        if not self.enabled:
            return False
        scoped_process_guids = _host_scoped_values(
            observation, "process_guid", observation.process_guids
        )
        params = {
            "tenant": str(tenant_id),
            "observation_id": observation.key,
            "key": observation.key,
            "role": observation.role,
            "techniques": observation.techniques,
            "hosts": observation.hosts,
            "users": observation.users,
            "ips": observation.ips,
            "domains": observation.domains,
            "process_names": observation.process_names,
            "urls": observation.urls,
            "files": observation.files,
            "registry_keys": observation.registry_keys,
            "commands": observation.commands,
            "entity_artifacts": observation.entity_artifacts,
            "catalog_version": observation.catalog_version,
            "schema_hash": observation.schema_hash,
            "search_hash": observation.search_hash,
            "role_family": observation.role_family,
            "role_detail": observation.role_detail,
            "c2_family": observation.c2_family,
            "alerts": observation.alert_ids,
            "first_seen": observation.first_seen.isoformat() if observation.first_seen else None,
            "last_seen": observation.last_seen.isoformat() if observation.last_seen else None,
            "time_quality": observation.time_quality,
            "normalizer_version": observation.normalizer_version,
            "search_windows": [
                {
                    "window_id": window.window_id,
                    "earliest": window.earliest,
                    "latest": window.latest,
                    "search_time": window.search_time,
                    "configured_earliest": window.configured_earliest,
                    "configured_latest": window.configured_latest,
                    "source": window.source,
                    "rule_id": window.rule_id,
                    "rule_name": window.rule_name,
                    "duration_seconds": window.duration_seconds,
                    "quality": window.quality,
                    "specificity": window.specificity,
                    "normalizer_version": window.normalizer_version,
                    "alert_ids": list(window.alert_ids),
                }
                for window in observation.search_windows
            ],
        }
        try:
            session = None
            try:
                session = self._driver.session(database=settings.neo4j_database)
                result = await session.run(
                    _ALERT_LINK_REPLACE,
                    tenant=str(tenant_id),
                    observation_id=observation.key,
                    alerts=[str(alert_id) for alert_id in observation.alert_ids],
                )
                await result.consume()

                # Execute the alert merge and consume the result
                result = await session.run(_ALERT_MERGE, **params)
                await result.consume()

                result = await session.run(
                    _SEARCH_WINDOW_LINK_REPLACE,
                    tenant=str(tenant_id),
                    observation_id=observation.key,
                )
                await result.consume()

                for window in params["search_windows"]:
                    result = await session.run(
                        _SEARCH_WINDOW_MERGE,
                        tenant=str(tenant_id),
                        observation_id=observation.key,
                        **window,
                    )
                    await result.consume()

                # Execute entity merges sequentially, consuming each result
                relation_values = [
                    ("OBSERVED_ON", observation.hosts),
                    ("INVOLVES_USER", observation.users),
                    ("USES_IP", observation.ips),
                    ("QUERIED_DOMAIN", observation.domains),
                    ("MATCHES_HASH", observation.hashes),
                    ("INVOKES_PROCESS", scoped_process_guids),
                    (
                        "INVOLVES_PROCESS",
                        _host_scoped_values(
                            observation, "process_name", observation.process_names
                        ),
                    ),
                    ("USES_URL", observation.urls),
                    (
                        "TOUCHES_FILE",
                        _host_scoped_values(observation, "file", observation.files),
                    ),
                    (
                        "WRITES_REGISTRY",
                        _host_scoped_values(
                            observation, "registry", observation.registry_keys
                        ),
                    ),
                    (
                        "EXECUTES_COMMAND",
                        _host_scoped_values(observation, "command", observation.commands),
                    ),
                ]
                relation_values.extend(
                    (
                        relation,
                        _host_scoped_values(
                            observation,
                            kind,
                            observation.entity_artifacts.get(kind, []),
                        ),
                    )
                    for kind, relation in _ARTIFACT_RELATIONS.items()
                )
                for relation, values in relation_values:
                    if not values:
                        continue
                    result = await session.run(
                        _ENTITY_MERGE[relation][2],
                        tenant=str(tenant_id),
                        observation_id=observation.key,
                        values=list(values),
                    )
                    await result.consume()

                if scoped_process_guids:
                    result = await session.run(
                        _LEGACY_PROCESS_LINK_DELETE,
                        tenant=str(tenant_id),
                        observation_id=observation.key,
                    )
                    await result.consume()
                self._fail_count = 0
                return True
            finally:
                if session is not None:
                    try:
                        await session.close()
                    except Exception as close_exc:  # noqa: BLE001
                        logger.warning("graph.session_close_failed", error=str(close_exc)[:100])
        except Exception as exc:  # noqa: BLE001 — never block case creation
            self._fail_count += 1
            if self._fail_count == 1 or self._fail_count % 50 == 0:
                logger.warning(
                    "graph.write_failed",
                    observation=observation.key,
                    error=str(exc)[:200],
                    consecutive_failures=self._fail_count,
                )
            return False


__all__ = ["GraphProjector", "OBSERVATION_RELATIONSHIPS"]
