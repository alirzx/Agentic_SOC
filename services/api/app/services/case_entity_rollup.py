"""Tenant-scoped Case entity rollup and DNS provenance loader."""

from __future__ import annotations

import json
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession


async def load_case_entity_rollup(
    db: AsyncSession,
    *,
    tenant_id: UUID,
    case_id: UUID,
    limit: int = 100,
) -> list[dict[str, Any]]:
    """Load projected Case entities with scoped Observation/Window provenance."""
    rows = (
        await db.execute(
            text(
                """
                SELECT entity_type, normalized_value, display_value,
                       alert_count, observation_count, first_seen, last_seen, source
                  FROM case_entities
                 WHERE tenant_id = :tenant_id AND case_id = :case_id
                 ORDER BY alert_count DESC, observation_count DESC,
                          entity_type, normalized_value
                 LIMIT :limit
                """
            ).bindparams(tenant_id=tenant_id, case_id=case_id, limit=max(1, limit))
        )
    ).mappings().all()
    if not rows:
        return []

    entity_keys = [(str(row["entity_type"]), str(row["normalized_value"])) for row in rows]
    entity_types = sorted({key[0] for key in entity_keys})
    normalized_values = sorted({key[1] for key in entity_keys})

    alert_rows = (
        await db.execute(
            text(
                """
                SELECT entity_type, normalized_value, alert_id
                  FROM case_entity_alerts
                 WHERE tenant_id = :tenant_id
                   AND case_id = :case_id
                   AND entity_type = ANY(:entity_types)
                   AND normalized_value = ANY(:normalized_values)
                 ORDER BY alert_id
                """
            ).bindparams(
                tenant_id=tenant_id,
                case_id=case_id,
                entity_types=entity_types,
                normalized_values=normalized_values,
            )
        )
    ).mappings().all()

    observation_rows = (
        await db.execute(
            text(
                """
                SELECT ceo.entity_type, ceo.normalized_value, ceo.observation_key,
                       o.first_seen, o.last_seen, o.search_windows
                  FROM case_entity_observations ceo
                  JOIN correlation_observations o
                    ON o.tenant_id = ceo.tenant_id
                   AND o.observation_key = ceo.observation_key
                 WHERE ceo.tenant_id = :tenant_id
                   AND ceo.case_id = :case_id
                   AND ceo.entity_type = ANY(:entity_types)
                   AND ceo.normalized_value = ANY(:normalized_values)
                 ORDER BY ceo.observation_key
                """
            ).bindparams(
                tenant_id=tenant_id,
                case_id=case_id,
                entity_types=entity_types,
                normalized_values=normalized_values,
            )
        )
    ).mappings().all()

    alerts_by_entity: dict[tuple[str, str], list[str]] = {}
    for row in alert_rows:
        key = (str(row["entity_type"]), str(row["normalized_value"]))
        alerts_by_entity.setdefault(key, []).append(str(row["alert_id"]))

    observations_by_entity: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in observation_rows:
        key = (str(row["entity_type"]), str(row["normalized_value"]))
        observations_by_entity.setdefault(key, []).append(dict(row))

    result: list[dict[str, Any]] = []
    for row in rows:
        entity_type = str(row["entity_type"])
        normalized = str(row["normalized_value"])
        key = (entity_type, normalized)
        alert_ids = sorted(set(alerts_by_entity.get(key, [])))
        observation_rows_for_entity = observations_by_entity.get(key, [])

        observation_keys = sorted(
            {str(item["observation_key"]) for item in observation_rows_for_entity}
        )
        dns_provenance: list[dict[str, Any]] = []
        if entity_type == "domain":
            direct_alerts = set(alert_ids)
            for observation in observation_rows_for_entity:
                scoped_windows: list[dict[str, Any]] = []
                windows = observation.get("search_windows")
                if isinstance(windows, str):
                    try:
                        windows = json.loads(windows)
                    except (TypeError, ValueError):
                        windows = []
                for window in windows if isinstance(windows, list) else []:
                    if not isinstance(window, dict):
                        continue
                    direct_ids = sorted(
                        direct_alerts.intersection(str(value) for value in (window.get("alert_ids") or []))
                    )
                    if not direct_ids:
                        continue
                    scoped_window = dict(window)
                    scoped_window["alert_ids"] = direct_ids
                    scoped_windows.append(scoped_window)
                dns_provenance.append(
                    {
                        "observation_key": str(observation["observation_key"]),
                        "first_seen": observation.get("first_seen"),
                        "last_seen": observation.get("last_seen"),
                        "search_windows": scoped_windows,
                    }
                )

        result.append(
            {
                "entity_type": entity_type,
                "normalized_value": normalized,
                "display_value": str(row["display_value"]),
                "alert_count": int(row["alert_count"] or 0),
                "observation_count": int(row["observation_count"] or 0),
                "first_seen": row.get("first_seen"),
                "last_seen": row.get("last_seen"),
                "source": str(row["source"]),
                "alert_ids": alert_ids[:50],
                "observation_keys": observation_keys[:50],
                "dns_provenance": dns_provenance[:20],
            }
        )
    return result
