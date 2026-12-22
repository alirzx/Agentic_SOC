"""Attach/detach dedup witnesses to Cases.

A dedup witness is a soft-deduplicated (loser) alert whose canonical winner is
a member of the Case. Witnesses are stored in ``case_dedup_witnesses`` and are
never case members: their ``alerts.case_id`` stays NULL and they never enter
``aisoc_cases.alert_ids``.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any
from uuid import UUID


def _uuid_list(values: Sequence[Any] | None) -> list[UUID]:
    out: list[UUID] = []
    for value in values or ():
        if value is None:
            continue
        parsed = value if isinstance(value, UUID) else UUID(str(value))
        if parsed not in out:
            out.append(parsed)
    return out


async def attach_case_witnesses(
    conn: Any,
    tenant_id: UUID,
    case_id: UUID | str,
    canonical_ids: Sequence[Any] | None,
    *,
    witness_ids: Sequence[Any] | None = None,
    source: str = "correlation-engine",
    attached_by: str | None = "correlation-engine",
) -> int:
    """Link loser alerts of ``canonical_ids`` to ``case_id``.

    Only losers that already carry ``canonical_alert_id`` pointing at one of the
    case's canonical winners are attached. Existing rows are left untouched.
    Returns the number of newly inserted witness rows.
    """
    canonical = _uuid_list(canonical_ids)
    if not canonical:
        return 0
    witnesses = _uuid_list(witness_ids)
    row = await conn.fetchrow(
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
                   $5,
                   $6
              FROM alerts a
             WHERE a.tenant_id = $1
               AND a.canonical_alert_id = ANY($3::uuid[])
               AND a.id <> ALL($3::uuid[])
               AND (
                     cardinality($4::uuid[]) = 0
                     OR a.id = ANY($4::uuid[])
               )
            ON CONFLICT (tenant_id, case_id, alert_id) DO NOTHING
            RETURNING alert_id
        )
        SELECT count(*) AS inserted FROM inserted
        """,
        tenant_id,
        UUID(str(case_id)),
        canonical,
        witnesses,
        attached_by,
        source,
    )
    return int(row["inserted"] if row else 0)


async def detach_case_witnesses(
    conn: Any,
    tenant_id: UUID,
    case_id: UUID | str,
    *,
    canonical_ids: Sequence[Any] | None = None,
    alert_ids: Sequence[Any] | None = None,
) -> int:
    """Remove witness rows for a Case, optionally scoped to winners or alerts."""
    canonical = _uuid_list(canonical_ids)
    alerts = _uuid_list(alert_ids)
    result = await conn.execute(
        """
        DELETE FROM case_dedup_witnesses
         WHERE tenant_id = $1
           AND case_id = $2::uuid
           AND (cardinality($3::uuid[]) = 0 OR canonical_alert_id = ANY($3::uuid[]))
           AND (cardinality($4::uuid[]) = 0 OR alert_id = ANY($4::uuid[]))
        """,
        tenant_id,
        UUID(str(case_id)),
        canonical,
        alerts,
    )
    try:
        return int(str(result).split()[-1])
    except (ValueError, IndexError):
        return 0


__all__ = ["attach_case_witnesses", "detach_case_witnesses"]
