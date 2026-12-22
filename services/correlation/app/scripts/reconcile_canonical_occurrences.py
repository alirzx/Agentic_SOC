"""Reconcile PostgreSQL and Neo4j to the canonical-winner occurrence model.

This script is read-only unless --execute is provided. It is intentionally
tenant-scoped and never deletes loser alert rows.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import uuid
from collections import defaultdict
from typing import Any

import asyncpg

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}")


def parse_canonical_id(tags: Any) -> uuid.UUID | None:
    values: list[str] = []
    if isinstance(tags, list):
        values.extend(str(value) for value in tags)
    elif isinstance(tags, dict):
        for key, value in tags.items():
            values.append(f"{key}:{value}")
    elif isinstance(tags, str):
        text = tags.strip()
        if text:
            try:
                decoded = json.loads(text)
                if isinstance(decoded, list):
                    values.extend(str(value) for value in decoded)
                elif isinstance(decoded, dict):
                    values.extend(str(value) for value in decoded.values())
                else:
                    values.append(str(decoded))
            except json.JSONDecodeError:
                values.append(text)

    for value in values:
        match = re.search(r"(?:deduplicated_into|canonical_alert):([^,\]\s]+)", value)
        if match:
            candidate = match.group(1)
            if UUID_RE.fullmatch(candidate):
                return uuid.UUID(candidate)

    return None


def normalize_database_url(url: str) -> str:
    if url.startswith("postgresql+asyncpg://"):
        return "postgresql://" + url[len("postgresql+asyncpg://") :]
    return url


def neo4j_http_uri() -> str:
    explicit = os.getenv("NEO4J_HTTP_URI", "").strip()
    if explicit:
        return explicit.rstrip("/")

    bolt_uri = os.getenv("NEO4J_URI", "bolt://localhost:7687").strip()
    if bolt_uri.startswith("bolt://"):
        host = bolt_uri[len("bolt://") :].split("/", 1)[0].rsplit(":", 1)[0]
        return f"http://{host}:7474"
    return bolt_uri.rstrip("/")


async def neo4j_attach_witnesses(
    tenant_id: uuid.UUID,
    loser_to_winner: dict[uuid.UUID, uuid.UUID],
) -> None:
    import urllib.request

    uri = neo4j_http_uri()
    user = os.getenv("NEO4J_USER", "neo4j")
    password = os.getenv("NEO4J_PASSWORD", "")
    if not password:
        raise RuntimeError("NEO4J_PASSWORD is required for Neo4j reconciliation")

    by_winner: dict[str, list[str]] = {}
    for loser_id, winner_id in loser_to_winner.items():
        by_winner.setdefault(str(winner_id), []).append(str(loser_id))

    statements = []
    for winner_id, loser_ids in by_winner.items():
        statements.append(
            {
                "statement": """
                    MATCH (o:Observation {tenant_id: $tenant})-[:CONTAINS_ALERT]->
                          (w:Alert {tenant_id: $tenant, alert_id: $winner})
                    WITH o
                    UNWIND $losers AS loser_id
                    MERGE (a:Alert {tenant_id: $tenant, alert_id: loser_id})
                    MERGE (o)-[:CONTAINS_ALERT]->(a)
                """,
                "parameters": {
                    "tenant": str(tenant_id),
                    "winner": winner_id,
                    "losers": loser_ids,
                },
            }
        )

    import base64

    credentials = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    payload = json.dumps({"statements": statements}).encode("utf-8")
    request = urllib.request.Request(
        f"{uri}/db/neo4j/tx/commit",
        data=payload,
        headers={"Authorization": f"Basic {credentials}", "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        body = json.loads(response.read().decode("utf-8"))
    if body.get("errors"):
        raise RuntimeError(body["errors"])


async def neo4j_sync_observations(
    tenant_id: uuid.UUID,
    observations: list[Any],
) -> None:
    """Replace Neo4j Observation and CONTAINS_ALERT state from PostgreSQL ledger."""
    import base64
    import urllib.request

    keys = [str(row["observation_key"]) for row in observations]
    statements = [
        {
            "statement": """
                MATCH (o:Observation {tenant_id: $tenant})
                WHERE NOT (coalesce(o.observation_id, o.key) IN $keys)
                DETACH DELETE o
            """,
            "parameters": {"tenant": str(tenant_id), "keys": keys},
        }
    ]

    for row in observations:
        key = str(row["observation_key"])
        alert_ids = [str(alert_id) for alert_id in (row["alert_ids"] or [])]
        statements.append(
            {
                "statement": """
                    MERGE (o:Observation {tenant_id: $tenant, observation_id: $key})
                    SET o.key = $key,
                        o.updated_at = datetime()
                    WITH o
                    OPTIONAL MATCH (o)-[r:CONTAINS_ALERT]->(a:Alert {tenant_id: $tenant})
                    WHERE a.alert_id IS NULL OR NOT (a.alert_id IN $alerts)
                    DELETE r
                """,
                "parameters": {
                    "tenant": str(tenant_id),
                    "key": key,
                    "alerts": alert_ids,
                },
            }
        )
        statements.append(
            {
                "statement": """
                    MERGE (o:Observation {tenant_id: $tenant, observation_id: $key})
                    SET o.key = $key,
                        o.updated_at = datetime()
                    WITH o
                    UNWIND $alerts AS alert_id
                    MERGE (a:Alert {tenant_id: $tenant, alert_id: alert_id})
                    MERGE (o)-[:CONTAINS_ALERT]->(a)
                """,
                "parameters": {
                    "tenant": str(tenant_id),
                    "key": key,
                    "alerts": alert_ids,
                },
            }
        )

    uri = neo4j_http_uri()
    user = os.getenv("NEO4J_USER", "neo4j")
    password = os.getenv("NEO4J_PASSWORD", "")
    if not password:
        raise RuntimeError("NEO4J_PASSWORD is required for Neo4j reconciliation")
    credentials = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    payload = json.dumps({"statements": statements}).encode("utf-8")
    request = urllib.request.Request(
        f"{uri}/db/neo4j/tx/commit",
        data=payload,
        headers={"Authorization": f"Basic {credentials}", "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        body = json.loads(response.read().decode("utf-8"))
    if body.get("errors"):
        raise RuntimeError(body["errors"])


async def reconcile(tenant_id: uuid.UUID, execute: bool) -> dict[str, Any]:
    database_url = os.getenv("DATABASE_URL", "")
    if not database_url:
        raise RuntimeError("DATABASE_URL is required")

    connection = await asyncpg.connect(normalize_database_url(database_url))
    try:
        loser_rows = await connection.fetch(
            """
            SELECT id, canonical_alert_id, case_id, tags, alert_dedup_key
              FROM alerts
             WHERE tenant_id = $1
               AND (
                     funnel_stage = 'deduplicated'
                  OR canonical_alert_id IS NOT NULL
               )
             ORDER BY created_at ASC
            """,
            tenant_id,
        )

        unresolved: list[str] = []
        winner_ids: set[uuid.UUID] = set()
        loser_to_winner: dict[uuid.UUID, uuid.UUID] = {}
        loser_case_ids: dict[uuid.UUID, uuid.UUID | None] = {}

        for row in loser_rows:
            loser_id = row["id"]
            winner_id = row["canonical_alert_id"] or parse_canonical_id(row["tags"])
            loser_case_ids[loser_id] = row["case_id"]
            if winner_id is None:
                unresolved.append(str(loser_id))
                continue
            if not isinstance(winner_id, uuid.UUID):
                winner_id = uuid.UUID(str(winner_id))
            loser_to_winner[loser_id] = winner_id
            winner_ids.add(winner_id)

        loser_ids = [row["id"] for row in loser_rows]
        winners_for_case: dict[uuid.UUID, list[uuid.UUID]] = defaultdict(list)
        winner_counts = defaultdict(int)
        for loser_id in loser_to_winner:
            winner_counts[loser_to_winner[loser_id]] += 1

        winner_case_ids: dict[uuid.UUID, uuid.UUID | None] = {}
        for winner_id in winner_ids:
            row = await connection.fetchrow(
                "SELECT case_id FROM alerts WHERE tenant_id = $1 AND id = $2",
                tenant_id,
                winner_id,
            )
            winner_case_ids[winner_id] = row["case_id"] if row else None

        target_case_ids: dict[uuid.UUID, uuid.UUID | None] = dict(winner_case_ids)
        for loser_id, winner_id in loser_to_winner.items():
            if target_case_ids[winner_id] is None and loser_case_ids[loser_id] is not None:
                target_case_ids[winner_id] = loser_case_ids[loser_id]

        observation_count = await connection.fetchval(
            """
            SELECT count(*)
              FROM correlation_observations
             WHERE tenant_id = $1
               AND alert_ids && $2::uuid[]
            """,
            tenant_id,
            loser_ids,
        )

        case_cache_count = await connection.fetchval(
            """
            SELECT count(*)
              FROM aisoc_cases
             WHERE tenant_id = $1
               AND alert_ids && $2::uuid[]
            """,
            tenant_id,
            loser_ids,
        )

        result = {
            "tenant_id": str(tenant_id),
            "mode": "execute" if execute else "dry-run",
            "losers": len(loser_ids),
            "resolved_losers": len(loser_to_winner),
            "unresolved_losers": unresolved,
            "canonical_winners": len(winner_ids),
            "case_caches_affected": case_cache_count,
            "observation_rows_affected": observation_count,
            "witnesses_attached": 0,
        }

        if not execute:
            return result

        if unresolved:
            raise RuntimeError(
                f"refusing execute with {len(unresolved)} unresolved loser winner(s): "
                + ", ".join(unresolved[:20])
            )

        async with connection.transaction():
            await connection.execute(
                "SELECT set_config('aisoc.allow_case_unlink','on',true)"
            )
            await connection.execute(
                "SELECT set_config('aisoc.allow_case_delete','on',true)"
            )
            await connection.execute(
                "SELECT set_config('aisoc.allow_case_dedupe','on',true)"
            )
            if loser_ids:
                await connection.execute(
                    """
                    UPDATE alerts
                       SET funnel_stage = 'deduplicated'
                     WHERE tenant_id = $1
                       AND id = ANY($2::uuid[])
                    """,
                    tenant_id,
                    loser_ids,
                )

                await connection.execute(
                    """
                    UPDATE aisoc_cases
                       SET alert_ids = ARRAY(
                             SELECT x
                               FROM unnest(COALESCE(alert_ids, '{}'::uuid[])) AS t(x)
                              WHERE NOT (x = ANY($2::uuid[]))
                           ),
                           updated_at = now()
                     WHERE tenant_id = $1
                       AND alert_ids && $2::uuid[]
                    """,
                    tenant_id,
                    loser_ids,
                )

                for loser_id, winner_id in loser_to_winner.items():
                    await connection.execute(
                        """
                        UPDATE correlation_observations
                           SET alert_ids = ARRAY(
                                 SELECT DISTINCT x
                                   FROM unnest(
                                     COALESCE(alert_ids, '{}'::uuid[])
                                     || ARRAY[$3::uuid]
                                   ) AS t(x)
                               ),
                               updated_at = now()
                         WHERE tenant_id = $1
                           AND $2 = ANY(COALESCE(alert_ids, '{}'::uuid[]))
                        """,
                        tenant_id,
                        winner_id,
                        loser_id,
                    )

            for loser_id, winner_id in loser_to_winner.items():
                await connection.execute(
                    """
                                            UPDATE alerts
                       SET funnel_stage = 'deduplicated',
                           canonical_alert_id = $3,
                           updated_at = now()
                     WHERE tenant_id = $1 AND id = $2
                    """,
                    tenant_id,
                    loser_id,
                    winner_id,
                )

                has_occurrence_table = await connection.fetchval(
                    "SELECT to_regclass('public.alert_occurrences') IS NOT NULL"
                )
                if has_occurrence_table:
                    await connection.execute(
                        """
                        INSERT INTO alert_occurrences (
                            id, tenant_id, alert_id, source_alert_id,
                            source_event_ids, seen_at, event_time,
                            entities, evidence, occurrence_meta
                        )
                        SELECT
                            gen_random_uuid(), $1, $2, $3,
                            COALESCE(a.source_event_ids, '[]'::jsonb),
                            COALESCE(a.event_time, a.created_at, now()),
                            COALESCE(a.event_time, a.created_at, now()),
                            COALESCE(a.entities, '{}'::jsonb),
                            COALESCE(a.iocs, '[]'::jsonb),
                            CAST($4 AS jsonb)
                          FROM alerts a
                         WHERE a.tenant_id = $1 AND a.id = $3
                           AND NOT EXISTS (
                               SELECT 1 FROM alert_occurrences o
                                WHERE o.tenant_id = $1
                                  AND o.alert_id = $2
                                  AND o.source_alert_id = $3
                           )
                        """,
                        tenant_id,
                        winner_id,
                        loser_id,
                        json.dumps({"layer": "reconcile_canonical_occurrences", "source": "live-audit"}),
                    )

            for winner_id in winner_ids:
                occurrence_count = 1 + winner_counts[winner_id]
                await connection.execute(
                    """
                    UPDATE alerts
                       SET occurrence_count = $3,
                           updated_at = now()
                     WHERE tenant_id = $1 AND id = $2
                    """,
                    tenant_id,
                    winner_id,
                    occurrence_count,
                )

                target_case_id = target_case_ids[winner_id]
                if target_case_id is not None:
                    winners_for_case[target_case_id].append(winner_id)
                    await connection.execute(
                        """
                        UPDATE alerts
                           SET case_id = $3,
                               correlation_state = 'cased',
                               funnel_stage = CASE
                                   WHEN funnel_stage IN ('jira_pushed', 'ready_for_jira') THEN funnel_stage
                                   ELSE 'cased'
                               END,
                               updated_at = now()
                         WHERE tenant_id = $1 AND id = $2
                        """,
                        tenant_id,
                        winner_id,
                        target_case_id,
                    )
                    await connection.execute(
                        """
                        UPDATE aisoc_cases
                           SET alert_ids = ARRAY(
                                 SELECT DISTINCT x
                                   FROM unnest(COALESCE(alert_ids, '{}'::uuid[]) || ARRAY[$3::uuid]) AS t(x)
                               ),
                               updated_at = now()
                         WHERE tenant_id = $1 AND id = $2
                        """,
                        tenant_id,
                        target_case_id,
                        winner_id,
                    )

            # Attach witnesses for every loser whose winner sits in a Case.
            # Cases are never deleted here, even when alert_ids looks empty.
            witnesses_attached = 0
            for target_case_id, winner_ids in winners_for_case.items():
                attached = await connection.fetch(
                    """
                    WITH inserted AS (
                        INSERT INTO case_dedup_witnesses (
                            tenant_id, case_id, alert_id, canonical_alert_id,
                            observation_key, attached_by, source
                        )
                        SELECT a.tenant_id,
                               $2::uuid,
                               a.id,
                               a.canonical_alert_id,
                               (
                                   SELECT o.observation_key
                                     FROM correlation_observations o
                                    WHERE o.tenant_id = a.tenant_id
                                      AND a.id = ANY(o.alert_ids)
                                    ORDER BY o.observation_key
                                    LIMIT 1
                               ),
                               'reconcile-script',
                               'reconcile'
                          FROM alerts a
                         WHERE a.tenant_id = $1
                           AND a.canonical_alert_id = ANY($3::uuid[])
                           AND a.id <> a.canonical_alert_id
                        ON CONFLICT (tenant_id, case_id, alert_id) DO NOTHING
                        RETURNING alert_id
                    )
                    SELECT count(*) AS n FROM inserted
                    """,
                    tenant_id,
                    target_case_id,
                    winner_ids,
                )
                witnesses_attached += int(attached[0]["n"] or 0) if attached else 0
            result["witnesses_attached"] = witnesses_attached

        if execute:
            observation_rows = await connection.fetch(
                """
                SELECT observation_key, alert_ids
                  FROM correlation_observations
                 WHERE tenant_id = $1
                 ORDER BY observation_key
                """,
                tenant_id,
            )
            await neo4j_sync_observations(tenant_id, observation_rows)

    finally:
        await connection.close()

    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Reconcile canonical winner and occurrence state")
    parser.add_argument("--tenant-id", required=True)
    parser.add_argument("--execute", action="store_true", help="Apply changes; default is dry-run")
    return parser


async def async_main() -> int:
    args = build_parser().parse_args()
    try:
        tenant_id = uuid.UUID(args.tenant_id)
    except ValueError:
        raise SystemExit("--tenant-id must be a UUID")

    result = await reconcile(tenant_id, args.execute)
    print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    return 0


if __name__ == "__main__":
    asyncio.run(async_main())
