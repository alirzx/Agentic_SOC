"""Unlimited-eligibility, event-triggered `no_case` reassessment queue."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from app.safe_db import safe_execute, safe_executemany, safe_fetch, safe_transaction
from app.services.active_case_candidates import observation_from_row
from app.services.observations import Observation


@dataclass(frozen=True)
class QueuedReassessment:
    alert_id: uuid.UUID
    trigger_fingerprint: str
    trigger_observation_key: str
    trigger_tokens: tuple[str, ...]


_SEVERITY_PRIORITY = {"info": 0, "low": 20, "medium": 40, "high": 60, "critical": 80}


def reassessment_trigger_fingerprint(
    tenant_id: uuid.UUID,
    observation_key: str,
    tokens: Sequence[str],
    normalizer_version: str,
    catalog_version: str,
) -> str:
    payload = {
        "tenant_id": str(tenant_id),
        "observation_key": observation_key,
        "tokens": sorted(tokens),
        "normalizer_version": normalizer_version,
        "catalog_version": catalog_version,
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def priority_for_alert(severity: str, disposition: str) -> int:
    disposition_bonus = 200 if disposition == "true_positive" else 0
    return disposition_bonus + _SEVERITY_PRIORITY.get(str(severity).lower(), 0)


def strong_tokens(observation: Observation) -> tuple[str, ...]:
    return tuple(sorted(key.token for key in observation.keys if key.weight >= 2))


async def schedule_reassessments(
    pool: Any,
    tenant_id: uuid.UUID,
    observation: Observation,
    *,
    normalizer_version: str,
    max_candidates: int,
    triage_grace_seconds: int = 1800,
) -> int:
    """Enqueue a bounded token-triggered cohort across all retained tenant history."""
    tokens = strong_tokens(observation)
    if not tokens or max_candidates <= 0:
        return 0

    rows = await safe_fetch(
        pool,
        """
        WITH matched AS (
            SELECT token_index.observation_key,
                   count(DISTINCT token_index.token)::INTEGER AS token_matches
              FROM correlation_observation_token_index token_index
             WHERE token_index.tenant_id = $1
               AND token_index.token = ANY($2::TEXT[])
             GROUP BY token_index.observation_key
        ), candidates AS (
            SELECT alerts.id,
                   alerts.severity,
                   alerts.disposition,
                   sum(matched.token_matches)::INTEGER AS token_matches
              FROM matched
              JOIN correlation_observations observations
                ON observations.tenant_id = $1
               AND observations.observation_key = matched.observation_key
              JOIN alerts
                ON alerts.tenant_id = observations.tenant_id
               AND alerts.id = ANY(observations.alert_ids)
             WHERE alerts.case_id IS NULL
               AND alerts.canonical_alert_id IS NULL
               AND alerts.funnel_stage IS DISTINCT FROM 'deduplicated'
               AND alerts.correlation_state = 'no_case'
               AND COALESCE(alerts.disposition, '') NOT IN
                   ('false_positive','benign','benign_true_positive')
               AND (
                    NULLIF(BTRIM(COALESCE(alerts.disposition, '')), '') IS NOT NULL
                    OR alerts.created_at <= now() - make_interval(secs => $4)
               )
             GROUP BY alerts.id, alerts.severity, alerts.disposition
        )
        SELECT id, severity, disposition, token_matches
          FROM candidates
         ORDER BY
            CASE disposition WHEN 'true_positive' THEN 0 ELSE 1 END,
            CASE severity
                WHEN 'critical' THEN 0
                WHEN 'high' THEN 1
                WHEN 'medium' THEN 2
                WHEN 'low' THEN 3
                ELSE 4
            END,
            token_matches DESC,
            id
         LIMIT $3
        """,
        tenant_id,
        list(tokens),
        max_candidates,
        triage_grace_seconds,
        operation_name="find_reassessment_candidates",
    )
    if not rows:
        return 0

    fingerprint = reassessment_trigger_fingerprint(
        tenant_id,
        observation.key,
        tokens,
        normalizer_version,
        observation.catalog_version,
    )
    token_json = json.dumps(list(tokens), separators=(",", ":"))
    values = [
        (
            tenant_id,
            row["id"],
            fingerprint,
            observation.key,
            token_json,
            priority_for_alert(str(row["severity"] or ""), str(row["disposition"] or "")),
        )
        for row in rows
    ]
    success = await safe_executemany(
        pool,
        """
        INSERT INTO correlation_reassessment_queue (
            tenant_id, alert_id, trigger_fingerprint, trigger_observation_key,
            trigger_tokens, priority, available_at, state, claimed_at, claimed_by,
            last_error, created_at, updated_at
        ) VALUES ($1, $2, $3, $4, $5::jsonb, $6, now(), 'pending', NULL, NULL,
                  NULL, now(), now())
        ON CONFLICT (tenant_id, alert_id) DO UPDATE
           SET trigger_fingerprint = EXCLUDED.trigger_fingerprint,
               trigger_observation_key = EXCLUDED.trigger_observation_key,
               trigger_tokens = EXCLUDED.trigger_tokens,
               priority = EXCLUDED.priority,
               available_at = now(),
               state = 'pending',
               claimed_at = NULL,
               claimed_by = NULL,
               last_error = NULL,
               updated_at = now()
         WHERE correlation_reassessment_queue.state <> 'claimed'
           AND correlation_reassessment_queue.trigger_fingerprint
               IS DISTINCT FROM EXCLUDED.trigger_fingerprint
        """,
        values,
        operation_name="enqueue_reassessment_candidates",
    )
    return len(rows) if success else 0


async def schedule_version_reassessments(
    pool: Any,
    tenant_id: uuid.UUID,
    *,
    normalizer_version: str,
    max_candidates: int,
    triage_grace_seconds: int = 1800,
) -> int:
    """Schedule a bounded, tenant-wide normalizer invalidation pass."""
    if max_candidates <= 0:
        return 0
    rows = await safe_fetch(
        pool,
        """
        WITH indexed AS (
            SELECT alerts.id AS alert_id,
                   alerts.severity,
                   alerts.disposition,
                   observations.observation_key,
                   observations.tokens,
                   observations.catalog_version,
                   row_number() OVER (
                       PARTITION BY alerts.id
                       ORDER BY observations.last_seen DESC NULLS LAST,
                                observations.observation_key
                   ) AS observation_rank
              FROM alerts
              JOIN correlation_observations observations
                ON observations.tenant_id = alerts.tenant_id
               AND alerts.id = ANY(observations.alert_ids)
             WHERE alerts.tenant_id = $1
               AND alerts.case_id IS NULL
               AND alerts.canonical_alert_id IS NULL
               AND alerts.funnel_stage IS DISTINCT FROM 'deduplicated'
               AND alerts.correlation_state = 'no_case'
               AND COALESCE(alerts.disposition, '') NOT IN
                   ('false_positive','benign','benign_true_positive')
               AND (
                    NULLIF(BTRIM(COALESCE(alerts.disposition, '')), '') IS NOT NULL
                    OR alerts.created_at <= now() - make_interval(secs => $4)
               )
               AND alerts.correlation_evidence_version IS DISTINCT FROM $2
        )
        SELECT alert_id, severity, disposition, observation_key, tokens,
               catalog_version
          FROM indexed
         WHERE observation_rank = 1
         ORDER BY
            CASE disposition WHEN 'true_positive' THEN 0 ELSE 1 END,
            CASE severity
                WHEN 'critical' THEN 0
                WHEN 'high' THEN 1
                WHEN 'medium' THEN 2
                WHEN 'low' THEN 3
                ELSE 4
            END,
            alert_id
         LIMIT $3
        """,
        tenant_id,
        normalizer_version,
        max_candidates,
        triage_grace_seconds,
        operation_name="find_version_reassessment_candidates",
    )
    values: list[tuple[Any, ...]] = []
    for row in rows:
        raw_tokens = row["tokens"]
        if isinstance(raw_tokens, str):
            raw_tokens = json.loads(raw_tokens)
        tokens = tuple(str(value) for value in (raw_tokens or []))
        fingerprint = reassessment_trigger_fingerprint(
            tenant_id,
            str(row["observation_key"]),
            tokens,
            normalizer_version,
            str(row["catalog_version"] or ""),
        )
        values.append(
            (
                tenant_id,
                row["alert_id"],
                fingerprint,
                str(row["observation_key"]),
                json.dumps(tokens, separators=(",", ":")),
                priority_for_alert(str(row["severity"] or ""), str(row["disposition"] or "")),
            )
        )
    if not values:
        return 0
    success = await safe_executemany(
        pool,
        """
        INSERT INTO correlation_reassessment_queue (
            tenant_id, alert_id, trigger_fingerprint, trigger_observation_key,
            trigger_tokens, priority, available_at, state, claimed_at, claimed_by,
            last_error, created_at, updated_at
        ) VALUES ($1, $2, $3, $4, $5::jsonb, $6, now(), 'pending', NULL, NULL,
                  NULL, now(), now())
        ON CONFLICT (tenant_id, alert_id) DO UPDATE
           SET trigger_fingerprint = EXCLUDED.trigger_fingerprint,
               trigger_observation_key = EXCLUDED.trigger_observation_key,
               trigger_tokens = EXCLUDED.trigger_tokens,
               priority = EXCLUDED.priority,
               available_at = now(),
               state = 'pending',
               claimed_at = NULL,
               claimed_by = NULL,
               last_error = NULL,
               updated_at = now()
         WHERE correlation_reassessment_queue.state <> 'claimed'
           AND correlation_reassessment_queue.trigger_fingerprint
               IS DISTINCT FROM EXCLUDED.trigger_fingerprint
        """,
        values,
        operation_name="enqueue_version_reassessment_candidates",
    )
    return len(values) if success else 0


async def claim_reassessments(
    pool: Any,
    tenant_id: uuid.UUID,
    *,
    owner: str,
    limit: int,
    claim_ttl_minutes: int,
    triage_grace_seconds: int = 1800,
) -> list[QueuedReassessment]:
    """Claim a bounded, tenant-scoped queue cohort with stale-claim recovery."""
    await safe_execute(
        pool,
        """
        UPDATE correlation_reassessment_queue
           SET state = 'pending',
               claimed_at = NULL,
               claimed_by = NULL,
               updated_at = now()
         WHERE tenant_id = $1
           AND state = 'claimed'
           AND claimed_at < now() - make_interval(mins => $2)
        """,
        tenant_id,
        claim_ttl_minutes,
        operation_name="release_stale_reassessment_claims",
    )
    rows = await safe_fetch(
        pool,
        """
        WITH ready AS (
            SELECT queue.tenant_id, queue.alert_id
              FROM correlation_reassessment_queue queue
              JOIN alerts
                ON alerts.tenant_id = queue.tenant_id
               AND alerts.id = queue.alert_id
             WHERE queue.tenant_id = $1
               AND queue.state IN ('pending', 'deferred')
               AND queue.available_at <= now()
               AND alerts.case_id IS NULL
               AND alerts.canonical_alert_id IS NULL
               AND alerts.funnel_stage IS DISTINCT FROM 'deduplicated'
               AND alerts.correlation_state = 'no_case'
               AND COALESCE(alerts.disposition, '') NOT IN
                   ('false_positive','benign','benign_true_positive')
               AND (
                    NULLIF(BTRIM(COALESCE(alerts.disposition, '')), '') IS NOT NULL
                    OR alerts.created_at <= now() - make_interval(secs => $4)
               )
             ORDER BY queue.priority DESC, queue.available_at, queue.alert_id
             LIMIT $2
             FOR UPDATE OF queue SKIP LOCKED
        )
        UPDATE correlation_reassessment_queue queue
           SET state = 'claimed',
               claimed_at = now(),
               claimed_by = $3,
               attempts = attempts + 1,
               updated_at = now()
          FROM ready
         WHERE queue.tenant_id = ready.tenant_id
           AND queue.alert_id = ready.alert_id
        RETURNING queue.alert_id, queue.trigger_fingerprint,
                  queue.trigger_observation_key, queue.trigger_tokens
        """,
        tenant_id,
        limit,
        owner,
        triage_grace_seconds,
        operation_name="claim_reassessment_candidates",
    )
    result: list[QueuedReassessment] = []
    for row in rows:
        raw_tokens = row.get("trigger_tokens")
        if isinstance(raw_tokens, str):
            raw_tokens = json.loads(raw_tokens)
        result.append(
            QueuedReassessment(
                alert_id=row["alert_id"],
                trigger_fingerprint=str(row["trigger_fingerprint"]),
                trigger_observation_key=str(row["trigger_observation_key"]),
                trigger_tokens=tuple(str(value) for value in (raw_tokens or [])),
            )
        )
    return result


async def load_reassessment_pair(
    pool: Any,
    tenant_id: uuid.UUID,
    item: QueuedReassessment,
) -> tuple[list[Observation], Observation | None]:
    """Load historical observations for the queued alert and its trigger."""
    rows = await safe_fetch(
        pool,
        """
        SELECT observations.observation_key, observations.alert_ids,
               observations.role, observations.techniques, observations.hosts,
               observations.users, observations.ips, observations.domains,
               observations.hashes, observations.process_guids,
               observations.first_seen, observations.last_seen,
               observations.time_quality, observations.normalizer_version,
               observations.tokens, observations.token_weights,
               observations.stories, observations.kill_chain,
               observations.catalog_version, observations.role_family,
               observations.role_detail, observations.c2_family
          FROM correlation_observations observations
         WHERE observations.tenant_id = $1
           AND (
               $2::uuid = ANY(observations.alert_ids)
               OR observations.observation_key = $3
           )
         ORDER BY observations.last_seen DESC NULLS LAST,
                  observations.observation_key
         LIMIT 33
        """,
        tenant_id,
        item.alert_id,
        item.trigger_observation_key,
        operation_name="load_reassessment_pair",
    )
    historical: list[Observation] = []
    trigger: Observation | None = None
    for row in rows:
        observation = observation_from_row(row)
        if observation.key == item.trigger_observation_key:
            trigger = observation
        if str(item.alert_id) in observation.alert_ids:
            historical.append(observation)
    return historical[:32], trigger


async def complete_reassessment(
    pool: Any,
    tenant_id: uuid.UUID,
    item: QueuedReassessment,
    *,
    normalizer_version: str,
) -> bool:
    async def _complete(conn) -> None:
        await conn.execute(
            """
            UPDATE correlation_reassessment_queue
               SET state = 'completed', claimed_at = NULL, claimed_by = NULL,
                   last_error = NULL, updated_at = now()
             WHERE tenant_id = $1 AND alert_id = $2
               AND trigger_fingerprint = $3
            """,
            tenant_id,
            item.alert_id,
            item.trigger_fingerprint,
        )
        await conn.execute(
            """
            UPDATE alerts
               SET correlation_evidence_version = $3,
                   updated_at = now()
             WHERE tenant_id = $1
               AND id = $2
               AND case_id IS NULL
               AND correlation_state = 'no_case'
            """,
            tenant_id,
            item.alert_id,
            normalizer_version,
        )

    return await safe_transaction(
        pool,
        _complete,
        operation_name="complete_reassessment_candidate",
    )


async def defer_reassessment(
    pool: Any,
    tenant_id: uuid.UUID,
    item: QueuedReassessment,
    *,
    retry_seconds: int,
    error: str,
) -> bool:
    return await safe_execute(
        pool,
        """
        UPDATE correlation_reassessment_queue
           SET state = 'deferred',
               available_at = now() + make_interval(secs => $4),
               claimed_at = NULL,
               claimed_by = NULL,
               last_error = $5,
               updated_at = now()
         WHERE tenant_id = $1 AND alert_id = $2
           AND trigger_fingerprint = $3
        """,
        tenant_id,
        item.alert_id,
        item.trigger_fingerprint,
        retry_seconds,
        str(error).replace("\r", "").replace("\n", " ")[:500],
        operation_name="defer_reassessment_candidate",
    )
