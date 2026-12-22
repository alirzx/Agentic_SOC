"""Report and repair missing dedup-witness links for a tenant.

Dry-run by default. ``--execute`` only inserts missing rows in
``case_dedup_witnesses`` and flags memberless Cases for review. It never deletes
a Case and never clears ``alerts.case_id``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import uuid
from collections.abc import Mapping
from typing import Any

import asyncpg

from app.scripts.reconcile_canonical_occurrences import normalize_database_url


async def repair(tenant_id: uuid.UUID, *, execute: bool) -> dict[str, Any]:
    database_url = os.getenv("DATABASE_URL", "")
    if not database_url:
        raise RuntimeError("DATABASE_URL is required")

    connection = await asyncpg.connect(normalize_database_url(database_url))
    try:
        empty_cases = await connection.fetch(
            """
            SELECT c.id
              FROM aisoc_cases c
             WHERE c.tenant_id = $1
               AND (c.created_by = 'correlation-engine'
                    OR c.creation_method = 'graph_correlation')
               AND NOT EXISTS (
                   SELECT 1 FROM alerts a
                    WHERE a.tenant_id = c.tenant_id
                      AND a.case_id = c.id
                      AND a.funnel_stage IS DISTINCT FROM 'deduplicated'
                      AND a.funnel_stage IS DISTINCT FROM 'suppressed'
                      AND a.canonical_alert_id IS NULL
               )
            """,
            tenant_id,
        )
        missing = await connection.fetchval(
            """
            SELECT count(*)
              FROM alerts a
              JOIN alerts w
                ON w.tenant_id = a.tenant_id
               AND w.id = a.canonical_alert_id
             WHERE a.tenant_id = $1
               AND a.canonical_alert_id IS NOT NULL
               AND a.id <> a.canonical_alert_id
               AND w.case_id IS NOT NULL
               AND NOT EXISTS (
                   SELECT 1 FROM case_dedup_witnesses cw
                    WHERE cw.tenant_id = a.tenant_id
                      AND cw.case_id = w.case_id
                      AND cw.alert_id = a.id
               )
            """,
            tenant_id,
        )

        result: dict[str, Any] = {
            "tenant_id": str(tenant_id),
            "mode": "execute" if execute else "dry-run",
            "cases_without_members": [str(row["id"]) for row in empty_cases],
            "missing_witnesses": int(missing or 0),
            "witnesses_attached": 0,
            "cases_flagged": 0,
        }
        if not execute:
            return result

        async with connection.transaction():
            attached = await connection.fetchval(
                """
                WITH inserted AS (
                    INSERT INTO case_dedup_witnesses (
                        tenant_id, case_id, alert_id, canonical_alert_id,
                        observation_key, attached_by, source
                    )
                    SELECT a.tenant_id,
                           w.case_id,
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
                           'repair-script',
                           'repair'
                      FROM alerts a
                      JOIN alerts w
                        ON w.tenant_id = a.tenant_id
                       AND w.id = a.canonical_alert_id
                     WHERE a.tenant_id = $1
                       AND a.canonical_alert_id IS NOT NULL
                       AND a.id <> a.canonical_alert_id
                       AND w.case_id IS NOT NULL
                    ON CONFLICT (tenant_id, case_id, alert_id) DO NOTHING
                    RETURNING alert_id
                )
                SELECT count(*) FROM inserted
                """,
                tenant_id,
            )
            result["witnesses_attached"] = int(attached or 0)

            if empty_cases:
                flagged = await connection.fetchval(
                    """
                    WITH updated AS (
                        UPDATE aisoc_cases c
                           SET tags = COALESCE(c.tags, '{}'::jsonb)
                                      || '{"needs_review": true, "ungrouped": true}'::jsonb,
                               updated_at = now()
                         WHERE c.tenant_id = $1
                           AND c.id = ANY($2::uuid[])
                        RETURNING id
                    )
                    SELECT count(*) FROM updated
                    """,
                    tenant_id,
                    [row["id"] for row in empty_cases],
                )
                result["cases_flagged"] = int(flagged or 0)

        return result
    finally:
        await connection.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Report or repair dedup-witness links for a tenant"
    )
    parser.add_argument("--tenant-id", required=True)
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Apply inserts/flagging; default is dry-run",
    )
    return parser


async def async_main() -> int:
    args = build_parser().parse_args()
    try:
        tenant_id = uuid.UUID(args.tenant_id)
    except ValueError:
        raise SystemExit("--tenant-id must be a UUID")
    result = await repair(tenant_id, execute=bool(args.execute))
    print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    return 0


if __name__ == "__main__":
    asyncio.run(async_main())
