"""Propagate analyst TP/escalate dispositions from soft-dedup occurrences
to their canonical winner and reopen correlation claim locks.

Soft-dedup occurrences are excluded from correlation claim. When an analyst
marks an occurrence ``true_positive`` / ``escalate``, the winner that
correlation *can* claim must inherit the verdict and have its ``no_case``
lock cleared so the next cycle can open (or re-open) a case.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

logger = structlog.get_logger(__name__)

_PROPAGATE_VERDICTS = frozenset({"true_positive", "escalate", "likely_tp"})


def _winner_ids_from_tags(tags: Any) -> list[uuid.UUID]:
    """Extract ``deduplicated_into:<uuid>`` winners from alert tags."""
    values: list[str] = []
    if isinstance(tags, list):
        values = [str(t) for t in tags]
    elif isinstance(tags, dict):
        # Some rows store tags as {tag: true} maps.
        values = [str(k) for k, v in tags.items() if v]
    winners: list[uuid.UUID] = []
    seen: set[uuid.UUID] = set()
    for raw in values:
        if not raw.startswith("deduplicated_into:"):
            continue
        token = raw.split(":", 1)[1].strip()
        try:
            wid = uuid.UUID(token)
        except ValueError:
            continue
        if wid not in seen:
            seen.add(wid)
            winners.append(wid)
    return winners


async def propagate_tp_to_canonical(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    alert_id: uuid.UUID,
    disposition: str,
    funnel_stage: str | None = None,
) -> list[uuid.UUID]:
    """Copy a strong disposition onto soft-dedup winners and unlock them.

    Returns the winner ids that were updated (empty when the alert is not
    an occurrence or the disposition is not TP-class).
    """
    disp = (disposition or "").strip().lower()
    if disp not in _PROPAGATE_VERDICTS:
        return []

    row = (
        await db.execute(
            text(
                """
                SELECT id, tags, funnel_stage, canonical_alert_id
                  FROM alerts
                 WHERE tenant_id = :tenant_id AND id = :alert_id
                """
            ).bindparams(tenant_id=tenant_id, alert_id=alert_id)
        )
    ).mappings().first()
    if row is None:
        return []

    winners = _winner_ids_from_tags(row["tags"])
    canonical_id = row.get("canonical_alert_id")
    if canonical_id is not None:
        try:
            cid = uuid.UUID(str(canonical_id))
        except ValueError:
            cid = None
        if cid is not None and cid not in winners and cid != alert_id:
            winners.append(cid)

    # Nothing to propagate when this row *is* the canonical winner.
    winners = [w for w in winners if w != alert_id]
    if not winners:
        return []

    now = datetime.now(UTC)
    # Only upgrade blank / weaker dispositions; never overwrite false_positive
    # that an analyst already set on the winner.
    result = await db.execute(
        text(
            """
            UPDATE alerts
               SET disposition = CASE
                     WHEN disposition IS NULL
                       OR disposition = ''
                       OR disposition IN ('likely_benign', 'needs_review', 'likely_tp')
                     THEN :disposition
                     ELSE disposition
                   END,
                   funnel_stage = CASE
                     WHEN funnel_stage = 'deduplicated' THEN funnel_stage
                     WHEN :funnel_stage IS NOT NULL AND case_id IS NULL THEN :funnel_stage
                     ELSE funnel_stage
                   END,
                   correlation_state = CASE
                     WHEN case_id IS NULL
                       AND correlation_state IN ('no_case', 'claimed', 'deduplicated_into_case')
                     THEN NULL
                     ELSE correlation_state
                   END,
                   correlation_owner = CASE
                     WHEN case_id IS NULL THEN NULL
                     ELSE correlation_owner
                   END,
                   updated_at = :now
             WHERE tenant_id = :tenant_id
               AND id = ANY(CAST(:ids AS UUID[]))
         RETURNING id
            """
        ).bindparams(
            disposition=disp,
            funnel_stage=funnel_stage,
            now=now,
            tenant_id=tenant_id,
            ids=[str(w) for w in winners],
        )
    )
    updated = [r[0] for r in result.fetchall()]
    if updated:
        logger.info(
            "canonical_disposition.propagated",
            occurrence=str(alert_id),
            disposition=disp,
            winners=[str(w) for w in updated],
        )
    return updated
