"""Derived Case entity projection backed by correlation_observations."""

from __future__ import annotations

import ipaddress
import json
import time
import uuid
from collections.abc import Iterable
from typing import Any

import structlog

from app._vendor.correlation_core import normalize_account_identity
from app.safe_db import safe_fetch, safe_transaction

logger = structlog.get_logger()

CANONICAL_ENTITY_TYPES = frozenset(
    {
        "host",
        "user",
        "ip",
        "domain",
        "hash",
        "process_guid",
        "process",
        "url",
        "file",
        "registry_key",
        "command",
        "user_agent",
        "signature",
        "email_address",
        "email_subject",
        "service",
        "registry_value",
        "cloud_resource",
        "certificate",
    }
)


def _decode_mapping(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            decoded = json.loads(value)
            if isinstance(decoded, dict):
                return decoded
        except (json.JSONDecodeError, TypeError):
            return {}
    return {}


def _decode_json(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    if isinstance(value, str):
        try:
            decoded = json.loads(value)
            if isinstance(decoded, list):
                return decoded
        except (json.JSONDecodeError, TypeError):
            return []
    return []


def _normalize(entity_type: str, value: Any) -> tuple[str, str] | None:
    display = str(value).strip()
    if not display:
        return None

    if entity_type == "ip":
        candidate = display.strip("[]").lower()
        if candidate.startswith("::ffff:"):
            candidate = candidate[7:]
        try:
            display = str(ipaddress.ip_address(candidate))
        except ValueError:
            return None

    if entity_type == "host":
        display = display.rstrip(".").lower()
    elif entity_type == "domain":
        display = display.rstrip(".").lower()
    elif entity_type == "user":
        display = normalize_account_identity(display)

    normalized = display.casefold()
    if not normalized:
        return None
    return normalized, display


def _entity_artifact_map() -> dict[str, str]:
    return {
        "user_agent": "user_agent",
        "signature": "signature",
        "email_address": "email_address",
        "email_subject": "email_subject",
        "service": "service",
        "registry_value": "registry_value",
        "cloud_resource": "cloud_resource",
        "certificate": "certificate",
    }


async def rebuild_case_entity_projection(
    pool: Any,
    tenant_id: uuid.UUID,
    case_id: uuid.UUID,
) -> int:
    """Rebuild derived Case entities from correlation_observations only."""
    started = time.perf_counter()

    observations = await safe_fetch(
        pool,
        """
        SELECT o.observation_key, scoped.alert_ids AS scoped_alert_ids,
               o.first_seen, o.last_seen, o.hosts, o.users, o.ips, o.domains,
               o.hashes, o.process_guids, o.process_names, o.urls, o.files,
               o.registry_keys, o.commands, o.entity_artifacts
          FROM correlation_observations o
          JOIN (
              SELECT observation_key, array_agg(DISTINCT alert_id) AS alert_ids
                FROM case_observation_members
               WHERE tenant_id = $1 AND case_id = $2
               GROUP BY observation_key
          ) scoped
            ON scoped.observation_key = o.observation_key
         WHERE o.tenant_id = $1
        """,
        tenant_id,
        case_id,
        operation_name="case_entity_load_observations",
    )

    if not observations:
        await safe_transaction(
            pool,
            lambda conn: _delete_projection(conn, tenant_id, case_id),
            operation_name="case_entity_clear_empty",
        )
        return 0

    aggregates: dict[tuple[str, str], dict[str, Any]] = {}

    for row in observations:
        owned_ids = {uuid.UUID(str(value)) for value in (row["scoped_alert_ids"] or [])}
        if not owned_ids:
            continue

        observation_key = str(row["observation_key"])

        direct: dict[str, Iterable[Any]] = {
            "host": _decode_json(row["hosts"]),
            "user": _decode_json(row["users"]),
            "ip": _decode_json(row["ips"]),
            "domain": _decode_json(row["domains"]),
            "hash": _decode_json(row["hashes"]),
            "process_guid": _decode_json(row["process_guids"]),
            "process": _decode_json(row["process_names"]),
            "url": _decode_json(row["urls"]),
            "file": _decode_json(row["files"]),
            "registry_key": _decode_json(row["registry_keys"]),
            "command": _decode_json(row["commands"]),
        }

        artifact_map = _entity_artifact_map()
        artifacts = _decode_mapping(row["entity_artifacts"])
        for artifact_kind, entity_type in artifact_map.items():
            direct[entity_type] = _decode_json(artifacts.get(artifact_kind))

        for entity_type, values in direct.items():
            if entity_type not in CANONICAL_ENTITY_TYPES:
                continue
            for value in values:
                normalized_pair = _normalize(entity_type, value)
                if normalized_pair is None:
                    continue
                normalized, display = normalized_pair
                key = (entity_type, normalized)
                aggregate = aggregates.setdefault(
                    key,
                    {
                        "display": display,
                        "alert_ids": set(),
                        "observation_keys": set(),
                        "first_seen": row["first_seen"],
                        "last_seen": row["last_seen"],
                    },
                )
                aggregate["alert_ids"].update(owned_ids)
                aggregate["observation_keys"].add(observation_key)
                if row["first_seen"] is not None:
                    if aggregate["first_seen"] is None or row["first_seen"] < aggregate["first_seen"]:
                        aggregate["first_seen"] = row["first_seen"]
                if row["last_seen"] is not None:
                    if aggregate["last_seen"] is None or row["last_seen"] > aggregate["last_seen"]:
                        aggregate["last_seen"] = row["last_seen"]

    async def _write(conn: Any) -> None:
        await conn.execute(
            "DELETE FROM case_entity_observations WHERE tenant_id=$1 AND case_id=$2",
            tenant_id,
            case_id,
        )
        await conn.execute(
            "DELETE FROM case_entity_alerts WHERE tenant_id=$1 AND case_id=$2",
            tenant_id,
            case_id,
        )
        await conn.execute(
            "DELETE FROM case_entities WHERE tenant_id=$1 AND case_id=$2",
            tenant_id,
            case_id,
        )

        for (entity_type, normalized), aggregate in aggregates.items():
            await conn.execute(
                """
                INSERT INTO case_entities
                    (tenant_id, case_id, entity_type, normalized_value, display_value,
                     alert_count, observation_count, first_seen, last_seen, source, updated_at)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'correlation_observations',now())
                ON CONFLICT (tenant_id, case_id, entity_type, normalized_value)
                DO UPDATE SET display_value=EXCLUDED.display_value,
                              alert_count=EXCLUDED.alert_count,
                              observation_count=EXCLUDED.observation_count,
                              first_seen=EXCLUDED.first_seen,
                              last_seen=EXCLUDED.last_seen,
                              source=EXCLUDED.source,
                              updated_at=now()
                """,
                tenant_id,
                case_id,
                entity_type,
                normalized,
                aggregate["display"],
                len(aggregate["alert_ids"]),
                len(aggregate["observation_keys"]),
                aggregate["first_seen"],
                aggregate["last_seen"],
            )

            await conn.executemany(
                """
                INSERT INTO case_entity_alerts
                    (tenant_id, case_id, entity_type, normalized_value, alert_id, updated_at)
                VALUES ($1,$2,$3,$4,$5,now())
                ON CONFLICT DO NOTHING
                """,
                [
                    (tenant_id, case_id, entity_type, normalized, alert_id)
                    for alert_id in sorted(aggregate["alert_ids"])
                ],
            )

            await conn.executemany(
                """
                INSERT INTO case_entity_observations
                    (tenant_id, case_id, entity_type, normalized_value, observation_key, updated_at)
                VALUES ($1,$2,$3,$4,$5,now())
                ON CONFLICT DO NOTHING
                """,
                [
                    (tenant_id, case_id, entity_type, normalized, observation_key)
                    for observation_key in sorted(aggregate["observation_keys"])
                ],
            )

    await safe_transaction(
        pool,
        _write,
        operation_name="case_entity_projection_rebuild",
    )
    logger.info(
        "correlation.case_entity_projection_complete",
        tenant=str(tenant_id),
        case_id=str(case_id),
        observations=len(observations),
        entities=len(aggregates),
        duration_ms=round((time.perf_counter() - started) * 1000, 1),
    )
    return len(aggregates)


async def _delete_projection(conn: Any, tenant_id: uuid.UUID, case_id: uuid.UUID) -> None:
    await conn.execute(
        "DELETE FROM case_entity_observations WHERE tenant_id=$1 AND case_id=$2",
        tenant_id,
        case_id,
    )
    await conn.execute(
        "DELETE FROM case_entity_alerts WHERE tenant_id=$1 AND case_id=$2",
        tenant_id,
        case_id,
    )
    await conn.execute(
        "DELETE FROM case_entities WHERE tenant_id=$1 AND case_id=$2",
        tenant_id,
        case_id,
    )
