"""Explicit re-normalization for stale correlation observation ledger rows."""

from __future__ import annotations

import argparse
import asyncio
import uuid

import structlog

from app.core.config import settings
from app.db import create_pool
from app.safe_db import safe_fetch
from app.services.engine import CorrelationEngine
from app.services.frequency import common_values, count_keys
from app.services.graph import GraphProjector
from app.services.observations import group_observations

logger = structlog.get_logger()


def _stale_graph_keys(stale_rows, replacements) -> list[str]:
    replacement_keys = {replacement.key for replacement in replacements}
    return [
        str(row["observation_key"])
        for row in stale_rows
        if str(row["observation_key"]) not in replacement_keys
    ]


async def stale_observation_tenants(pool, *, tenant_id: str | None = None) -> list[dict]:
    parameters: list[object] = [settings.normalizer_version]
    tenant_filter = ""
    if tenant_id:
        tenant_filter = "AND tenant_id = $2"
        parameters.append(uuid.UUID(tenant_id))

    query = f"""
        SELECT tenant_id, COUNT(*) AS stale_count
          FROM correlation_observations
         WHERE normalizer_version IS DISTINCT FROM $1
            {tenant_filter}
         GROUP BY tenant_id
         ORDER BY tenant_id
    """
    rows = await safe_fetch(
        pool,
        query,
        *parameters,
        operation_name="list_stale_observations",
    )
    return [dict(row) for row in rows]


async def reindex_one_tenant(
    pool,
    tenant_id: uuid.UUID,
    *,
    graph: GraphProjector | None = None,
) -> dict:
    stale_rows = await safe_fetch(
        pool,
        """
        SELECT observation_key, alert_ids
          FROM correlation_observations
         WHERE tenant_id = $1
           AND normalizer_version IS DISTINCT FROM $2
        """,
        tenant_id,
        settings.normalizer_version,
        operation_name="load_stale_observations",
    )
    stale_alert_ids = sorted(
        {
            uuid.UUID(str(alert_id))
            for row in stale_rows
            for alert_id in (row["alert_ids"] or [])
        },
        key=str,
    )
    if not stale_alert_ids:
        return {
            "tenant_id": str(tenant_id),
            "stale_alert_ids": 0,
            "covered_alerts": 0,
            "replacement_observations": 0,
            "reprojected_observations": 0,
            "deleted_stale_graph_observations": False,
            "deleted_stale_rows": 0,
        }

    alert_rows = await safe_fetch(
        pool,
        """
        SELECT id, title, severity, rule_name, funnel_stage, case_id,
               created_at, tags, llm_payload
          FROM alerts
         WHERE tenant_id = $1
           AND id = ANY($2::uuid[])
           AND llm_payload IS NOT NULL
         ORDER BY created_at ASC, id ASC
        """,
        tenant_id,
        stale_alert_ids,
        operation_name="load_stale_observation_alerts",
    )
    found_ids = {uuid.UUID(str(row["id"])) for row in alert_rows}
    missing_ids = sorted(set(stale_alert_ids) - found_ids, key=str)
    if missing_ids:
        raise RuntimeError(
            "stale observation Alert IDs are missing from alerts; refusing deletion: "
            + ",".join(str(alert_id) for alert_id in missing_ids[:20])
        )

    engine = CorrelationEngine(pool)
    first_pass = await engine._extract_all(tenant_id, alert_rows)
    freq = count_keys(first_pass.values())
    common = common_values(freq, total_alerts=len(alert_rows))
    extracted = await engine._extract_all(
        tenant_id,
        alert_rows,
        freq=freq,
        common=common,
    )
    overrides = await engine._load_role_overrides(tenant_id)
    mitre_technique_roles, mitre_tactic_roles = await engine._load_mitre_role_maps()
    replacements = group_observations(
        engine._observations(
            alert_rows,
            extracted,
            overrides,
            mitre_technique_roles,
            mitre_tactic_roles,
        )
    )
    await engine._persist_observations(tenant_id, replacements)

    uncovered = await pool.fetch(
        """
        SELECT wanted.alert_id
          FROM unnest($2::uuid[]) AS wanted(alert_id)
         WHERE NOT EXISTS (
                   SELECT 1
                     FROM correlation_observations observation
                    WHERE observation.tenant_id = $1
                      AND observation.normalizer_version = $3
                      AND wanted.alert_id = ANY(observation.alert_ids)
               )
        """,
        tenant_id,
        stale_alert_ids,
        settings.normalizer_version,
    )
    if uncovered:
        raise RuntimeError(
            "stale observation coverage check failed; refusing deletion for "
            f"{len(uncovered)} Alert ID(s)"
        )

    projected_count = 0
    graph_cleanup_complete = False
    if graph is not None and graph.enabled:
        for replacement in replacements:
            if await graph.upsert_observation(str(tenant_id), replacement):
                projected_count += 1
        if projected_count == len(replacements):
            stale_only_keys = _stale_graph_keys(stale_rows, replacements)
            graph_cleanup_complete = not stale_only_keys or await graph.remove_observation_keys(
                str(tenant_id),
                stale_only_keys,
            )

    deleted = await pool.fetch(
        """
        DELETE FROM correlation_observations
         WHERE tenant_id = $1
           AND normalizer_version IS DISTINCT FROM $2
        RETURNING observation_key
        """,
        tenant_id,
        settings.normalizer_version,
    )
    return {
        "tenant_id": str(tenant_id),
        "stale_alert_ids": len(stale_alert_ids),
        "covered_alerts": len(stale_alert_ids) - len(uncovered),
        "replacement_observations": len(replacements),
        "reprojected_observations": projected_count,
        "deleted_stale_graph_observations": graph_cleanup_complete,
        "deleted_stale_rows": len(deleted),
    }


async def run_reindex(*, tenant_id: str | None = None, dry_run: bool = True) -> dict:
    pool = await create_pool()
    try:
        stale = await stale_observation_tenants(pool, tenant_id=tenant_id)
        if dry_run:
            return {"dry_run": True, "stale": stale}

        graph = GraphProjector()
        await graph.connect()
        try:
            results: list[dict] = []
            for item in stale:
                tenant = item["tenant_id"]
                results.append(
                    await reindex_one_tenant(pool, uuid.UUID(str(tenant)), graph=graph)
                )
            return {"dry_run": False, "stale_before": stale, "results": results}
        finally:
            await graph.close()
    finally:
        await pool.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tenant-id")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()

    result = asyncio.run(run_reindex(tenant_id=args.tenant_id, dry_run=not args.apply))
    logger.info("observation_reindex_complete", dry_run=result["dry_run"])
    print(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = ["reindex_one_tenant", "run_reindex", "stale_observation_tenants"]
