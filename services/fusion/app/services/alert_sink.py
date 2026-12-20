"""Persist fused alerts into the Postgres ``alerts`` table.

Phase 3.1 (world-class program) closed the second spine gap the reality audit
exposed: fusion published fused alerts to ``aisoc.alerts.fused`` and — before
this module — **nothing wrote them to the alert store**. The only writers were
the API's manual ``POST /alerts/submit`` endpoint and the demo seeder, so a
raw event could never become an alert row without a human in the loop.

Design constraints:

* **Fail-soft.** Fusion ran for months without a database; a Postgres outage
  must degrade to "fused alerts still stream over Kafka/WS, persistence
  resumes when the DB returns" — never crash the consumer.
* **Idempotent.** The insert is guarded by the alert's dedup fingerprint per
  tenant, so replaying a Kafka batch (consumer-group rebalance, restart
  mid-batch) cannot produce duplicate rows. Redis-only DUPLICATE decisions
  still attempt this INSERT so a prior fuse that never reached Postgres
  cannot leave /alerts empty.
* **Existing rows are not duplicated.** Fusion publishes DUPLICATE decisions
  downstream for observability; the sink treats them as idempotent upserts.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum
from uuid import UUID

import asyncpg
import structlog

from app.core.config import settings
from app.models.alert import FusedAlert
from app.services.content_identity import VERSION, ContentIdentity
from app.services.legacy_content import lock_digest

logger = structlog.get_logger()

class PersistOutcome(str, Enum):
    """Distinguishable outcomes of a persist attempt (issue #568).

    The old sink collapsed "inserted", "already-existed", "DB down", and
    "insert errored" all into ``None``, so the caller could not tell a real
    duplicate from an outage it should retry. Each state is now explicit.
    """

    INSERTED = "inserted"  # a new row was written; alert_id is the row id
    DUPLICATE = "duplicate"  # already existed (dedup hit or id conflict)
    UNAVAILABLE = "unavailable"  # DB unreachable — retryable, NOT a duplicate
    FAILED = "failed"  # insert errored (bad tenant, SQL error) — observable


@dataclass(frozen=True)
class PersistResult:
    """Outcome of :meth:`AlertSink.persist` plus the canonical alert id."""

    outcome: PersistOutcome
    alert_id: str | None = None
    triage_eligible: bool | None = None

    @property
    def persisted(self) -> bool:
        return self.outcome is PersistOutcome.INSERTED

    @property
    def durable(self) -> bool:
        """True when the alert is known to exist in the store (new or dup)."""
        return self.outcome in (PersistOutcome.INSERTED, PersistOutcome.DUPLICATE)


_INSERT_SQL = """
INSERT INTO alerts (
    id, tenant_id, title, description, severity, status, priority,
    mitre_tactics, mitre_techniques, iocs, entities, raw_event,
    dedup_hash, confidence, confidence_label, confidence_rationale,
    narrative, anomaly_score, event_time, first_seen, last_seen,
    created_at, updated_at, ai_recommendations, tags, enrichment_data,
    affected_ips, affected_users, affected_assets, child_alert_ids, is_merged,
    connector_id, connector_type, source_event_ids, ocsf_class_uid,
    rule_id, rule_name, affected_hosts, llm_payload
)
SELECT
    $1, $2, $3, $4, $5::text, 'new',
    CASE $5::text
        WHEN 'critical' THEN 95
        WHEN 'high' THEN 75
        WHEN 'medium' THEN 50
        WHEN 'low' THEN 30
        ELSE 10
    END,
    $6::jsonb, $7::jsonb, $8::jsonb, $9::jsonb, $10::jsonb,
    $11::text, $12, $13, $14::jsonb,
    $15, $16, COALESCE($17, NOW()), COALESCE($17, NOW()), COALESCE($17, NOW()),
    NOW(), NOW(), '[]'::jsonb, '[]'::jsonb, '{}'::jsonb,
    '[]'::jsonb, '[]'::jsonb, '[]'::jsonb, '[]'::jsonb, FALSE,
    $18, $19, $20::jsonb, $21,
    $22, $23, $24::jsonb, $25::jsonb
WHERE NOT EXISTS (
    SELECT 1 FROM alerts WHERE tenant_id = $2 AND (
        dedup_hash = $11::text OR (dedup_hash = $26::text AND connector_id = $18)
    )
)
ON CONFLICT DO NOTHING
RETURNING id
"""
# Two idempotency guards, complementary (issue #568):
#   * WHERE NOT EXISTS (tenant_id, dedup_hash) — content dedup; also protects
#     legacy rows written before ids were deterministic (random id, same hash).
#   * ON CONFLICT DO NOTHING — concurrent attempts can hit either the UUID
#     or the tenant/digest unique index. Verify the scoped row before reuse.
# NB: $11 (dedup_hash) is cast ::text in BOTH the INSERT target and the WHERE.
# `dedup_hash` is VARCHAR(64); a varchar/text mismatch makes asyncpg's prepare
# fail to unify parameter $11 ("inconsistent types deduced"), silently dropping
# every write. Pinning both uses to ::text makes the deduction unambiguous.
# $25 (llm_payload) is the curated LLM evidence payload from the connector
# query (migration 061); it stays NULL for connectors that emit none.


def _asyncpg_dsn(url: str) -> str:
    """Strip the SQLAlchemy driver suffix — asyncpg wants plain postgresql://."""
    return url.replace("postgresql+asyncpg://", "postgresql://", 1)


def _iocs(fused: FusedAlert) -> list[dict[str, str]]:
    alert = fused.alert
    out: list[dict[str, str]] = []
    for ioc_type, value in (
        ("ip", alert.src_ip),
        ("ip", alert.dst_ip),
        ("hash", alert.file_hash),
        ("domain", alert.domain),
        ("url", alert.url),
    ):
        if value:
            out.append({"type": ioc_type, "value": value})
    return out


def _entities(fused: FusedAlert) -> list[dict[str, str]]:
    alert = fused.alert
    out: list[dict[str, str]] = []
    if alert.hostname:
        out.append({"type": "host", "value": alert.hostname})
    if alert.username:
        out.append({"type": "user", "value": alert.username})
    return out


class AlertSink:
    """asyncpg-backed writer from the fusion pipeline into the alert store."""

    def __init__(self, database_url: str, pool_size: int = 2) -> None:
        self._dsn = _asyncpg_dsn(database_url)
        self._pool_size = pool_size
        self._pool: asyncpg.Pool | None = None
        self._connect_failed_logged = False

    async def start(self) -> None:
        """Open the pool. Failure is logged, not raised (fail-soft)."""
        try:
            self._pool = await asyncpg.create_pool(self._dsn, min_size=1, max_size=self._pool_size, timeout=10)
            logger.info("alert_sink.started")
        except Exception as exc:  # noqa: BLE001 — degrade, never crash the worker
            self._pool = None
            logger.error("alert_sink.connect_failed", error=str(exc))

    async def stop(self) -> None:
        if self._pool is not None:
            await self._pool.close()
            self._pool = None

    async def _ensure_pool(self) -> asyncpg.Pool | None:
        if self._pool is None:
            # One reconnect attempt per persist call — cheap when the DB is
            # down (fast connect error) and self-healing when it returns.
            await self.start()
        return self._pool

    async def resolve_rule_id(
        self,
        tenant_id: UUID,
        *,
        rule_id: str | None,
        rule_name: str | None,
    ) -> str | None:
        """Resolve a stable catalog rule_id from a rule name for a new alert."""
        existing = str(rule_id).strip() if rule_id is not None else ""
        if existing:
            return existing

        name = str(rule_name).strip() if rule_name is not None else ""
        if not name:
            return None

        pool = await self._ensure_pool()
        if pool is None:
            return existing or None

        try:
            row = await pool.fetchrow(
                """
                SELECT rule_id
                  FROM correlation_rule_catalog
                 WHERE rule_id IS NOT NULL
                   AND (tenant_id IS NULL OR tenant_id = $2)
                   AND (
                        lower(rule_name) = lower($1)
                        OR lower(content_name) = lower($1)
                        OR lower(regexp_replace(rule_name, '^escu - | - rule$', '', 'i'))
                           = lower(regexp_replace($1, '^escu - | - rule$', '', 'i'))
                   )
                 ORDER BY
                       CASE WHEN tenant_id = $2 THEN 0 ELSE 1 END,
                       rule_name
                 LIMIT 1
                """,
                name,
                tenant_id,
            )
        except Exception as exc:  # noqa: BLE001 — catalog lookup must never block persistence
            logger.warning("alert_sink.rule_catalog_lookup_failed", error_type=type(exc).__name__)
            return existing or None

        resolved = ""
        if row:
            try:
                resolved = str(row["rule_id"]).strip() if row["rule_id"] else ""
            except (KeyError, TypeError, AttributeError):
                resolved = ""
        return resolved or existing or None

    async def persist(self, fused: FusedAlert, *, content: ContentIdentity | None = None) -> PersistResult:
        """Insert one fused alert, returning a structured :class:`PersistResult`.

        The canonical alert id is ``fused.id`` (deterministic — issue #568), so
        even a duplicate / outage carries the id the row resolves to once the
        DB is reachable.
        """
        canonical_id = str(fused.id)
        # Always attempt the idempotent INSERT. Redis-only DUPLICATE must not
        # skip Postgres: a prior fuse can register the fingerprint while the
        # sink was down, leaving /alerts empty despite events_ingested > 0.
        pool = await self._ensure_pool()
        if pool is None:
            if not self._connect_failed_logged:
                logger.error("alert_sink.unavailable_dropping_persistence")
                self._connect_failed_logged = True
            return PersistResult(PersistOutcome.UNAVAILABLE, canonical_id)
        self._connect_failed_logged = False

        alert = fused.alert
        alert.rule_id = await self.resolve_rule_id(
            alert.tenant_id,
            rule_id=alert.rule_id,
            rule_name=alert.rule_name,
        )
        hosts = [alert.hostname] if alert.hostname else []
        # Optional title+rule+host collapse. Default OFF — Funnel already
        # groups by title in the UI, and this gate hid brand-new Splunk
        # notables behind "Events ingested" while /alerts stayed stale.
        scoped_splunk = alert.connector_type == "splunk" and alert.connector_id is not None
        enforce = content is not None and settings.alert_content_dedup_mode == "enforce"
        fingerprint = content.digest if enforce else alert.fingerprint()
        legacy_fingerprint = alert.fingerprint(legacy=True) if scoped_splunk and not enforce else None
        if settings.alert_display_dedup_enabled and not scoped_splunk:
            display_hit = await self.lookup_display_duplicate(
                alert.tenant_id,
                title=alert.title[:500],
                severity=alert.severity.value,
                rule_id=alert.rule_id,
                rule_name=alert.rule_name,
                hosts=hosts,
            )
            if display_hit:
                await self.touch_duplicate(
                    alert.tenant_id,
                    alert.fingerprint(),
                    event_time=alert.event_time,
                    original_id=display_hit,
                )
                await self._clear_persist_failed(alert.connector_id, alert.tenant_id)
                logger.info(
                    "alert_sink.display_dedup",
                    existing_id=display_hit,
                    title=alert.title[:120],
                )
                return PersistResult(PersistOutcome.DUPLICATE, display_hit)
        params = (
            fused.id,
            alert.tenant_id,
            alert.title[:500],
            alert.description or None,
            alert.severity.value,
            json.dumps(alert.mitre_tactics),
            json.dumps(alert.mitre_techniques),
            json.dumps(_iocs(fused)),
            json.dumps(_entities(fused)),
            json.dumps(alert.raw_event, default=str),
            fingerprint,
            int(round(fused.confidence_score * 100)),
            fused.confidence_label.value,
            json.dumps([f.model_dump() for f in fused.confidence_rationale]),
            fused.narrative,
            fused.anomaly_score,
            alert.event_time,
            alert.connector_id,
            alert.connector_type,
            json.dumps(alert.source_event_ids),
            alert.ocsf_class_uid,
            alert.rule_id,
            alert.rule_name,
            json.dumps(hosts),
            # Curated LLM evidence payload (migration 061). NULL for
            # connectors that do not emit one — never an empty JSON
            # object, which would lie about "payload present".
            json.dumps(alert.llm_payload, default=str)
            if alert.llm_payload
            else None,
            legacy_fingerprint,
        )
        try:
            async with pool.acquire() as conn:
                if enforce:
                    result = await self._persist_content(conn, fused, content, params)
                else:
                    row = await conn.fetchrow(_INSERT_SQL, *params)
                    if content and row:
                        await conn.execute(
                            """UPDATE alerts SET canonical_content_candidate=$3
                               WHERE tenant_id=$1 AND id=$2""",
                            alert.tenant_id, row["id"], content.digest,
                        )
            if enforce:
                if result.durable:
                    await self._clear_persist_failed(alert.connector_id, alert.tenant_id)
                return result
            if row is None:
                logger.debug("alert_sink.dedup_skip", fingerprint=alert.fingerprint())
                existing = await self.lookup_dedup(alert.tenant_id, alert.fingerprint())
                if existing is None and legacy_fingerprint is not None:
                    prior = await pool.fetchrow(
                        """SELECT id FROM alerts WHERE tenant_id=$1 AND connector_id=$2 AND dedup_hash=$3
                           ORDER BY created_at,id LIMIT 1""",
                        alert.tenant_id, alert.connector_id, legacy_fingerprint,
                    )
                    existing = str(prior["id"]) if prior else None
                if existing is None:
                    await self._bump_persist_failed(alert.connector_id, alert.tenant_id)
                    return PersistResult(PersistOutcome.FAILED)
                # Legacy rows used a random uuid4 with the same hash; RBA must
                # link to that stored id, not the fusion-minted uuid5.
                await self._clear_persist_failed(alert.connector_id, alert.tenant_id)
                return PersistResult(
                    PersistOutcome.DUPLICATE,
                    existing,
                )
            await self._clear_persist_failed(alert.connector_id, alert.tenant_id)
            return PersistResult(PersistOutcome.INSERTED, str(row["id"]))
        except asyncpg.ForeignKeyViolationError:
            logger.warning("alert_sink.unknown_tenant", tenant_id=str(alert.tenant_id))
            await self._bump_persist_failed(alert.connector_id, alert.tenant_id)
            return PersistResult(PersistOutcome.FAILED, None)
        except Exception as exc:  # noqa: BLE001 — one bad row must not wedge the consumer
            logger.error(
                "alert_sink.persist_failed",
                error_type=type(exc).__name__,
                connector_id=str(alert.connector_id) if alert.connector_id else None,
            )
            await self._bump_persist_failed(alert.connector_id, alert.tenant_id)
            return PersistResult(PersistOutcome.FAILED, None)

    async def _persist_content(self, conn, fused, identity, params):
        alert = fused.alert
        async with conn.transaction():
            # The existing unique alert row ID and tenant/dedup hash arbitrate
            # competing inserts. The caller publishes only after this commits.
            await conn.execute("SELECT set_config('app.current_tenant_id',$1,true)", str(alert.tenant_id))
            # Reviewed pre-104 identities retain the original UUID, source hash,
            # verdict and outbox. Shadow candidates alone never authorize reuse.
            await lock_digest(conn, identity.digest)
            legacy = await conn.fetch(
                """SELECT id,canonical_origin_occurrence FROM alerts
                   WHERE tenant_id=$1 AND connector_id=$2 AND canonical_content_candidate=$3
                     AND canonical_content_version=$4 AND canonical_origin_occurrence IS NOT NULL
                     AND connector_type='splunk' AND NOT is_merged
                   LIMIT 2 FOR UPDATE""",
                alert.tenant_id, alert.connector_id, identity.digest, VERSION,
            )
            if len(legacy) > 1:
                return PersistResult(PersistOutcome.FAILED)
            target = legacy[0]["id"] if legacy else fused.id
            row = None if legacy else await conn.fetchrow(_INSERT_SQL, *params)
            if legacy:
                primary = legacy[0]["canonical_origin_occurrence"]
            elif row is not None:
                await conn.execute(
                    """UPDATE alerts SET canonical_content_version=$3,canonical_origin_occurrence=$4
                       WHERE tenant_id=$1 AND id=$2""",
                    alert.tenant_id, target, VERSION, identity.occurrence_key,
                )
                primary = identity.occurrence_key
            else:
                primary = await conn.fetchval(
                    """SELECT canonical_origin_occurrence FROM alerts
                       WHERE tenant_id=$1 AND id=$2 AND dedup_hash=$3 AND canonical_content_version=$4""",
                    alert.tenant_id, target, identity.digest, VERSION,
                )
                if primary is None:
                    return PersistResult(PersistOutcome.FAILED)
            written = await conn.execute(
                """INSERT INTO alert_occurrences (
                   tenant_id,alert_id,occurrence_key,source_event_ids,event_time,seen_at,occurrence_meta)
                   VALUES ($1,$2,$3,$4::jsonb,$5,COALESCE($5,now()),$6::jsonb)
                   ON CONFLICT (tenant_id,alert_id,occurrence_key) WHERE occurrence_key IS NOT NULL DO NOTHING""",
                alert.tenant_id, target, identity.occurrence_key,
                json.dumps(alert.source_event_ids), identity.event_time,
                json.dumps({"fingerprint_version": VERSION}),
            )
            if written == "INSERT 0 1":
                await conn.execute(
                    """UPDATE alerts SET first_seen=LEAST(first_seen,$3::timestamptz),
                       last_seen=GREATEST(last_seen,$3::timestamptz),
                       occurrence_count=occurrence_count+$4::integer
                       WHERE tenant_id=$1 AND id=$2""",
                    alert.tenant_id, target, identity.event_time, int(row is None and identity.occurrence_key != primary),
                )
        outcome = PersistOutcome.INSERTED if row is not None else PersistOutcome.DUPLICATE
        return PersistResult(outcome, str(target), not legacy and identity.occurrence_key == primary)

    async def _bump_persist_failed(self, connector_id, tenant_id) -> None:
        """Increment fusion_persist_failed on the connector row — fail-soft."""
        if connector_id is None:
            return
        pool = await self._ensure_pool()
        if pool is None:
            return
        try:
            async with pool.acquire() as conn:
                await conn.execute(
                    "UPDATE connectors SET fusion_persist_failed = fusion_persist_failed + 1,"
                    " updated_at = NOW() WHERE id = $1 AND tenant_id = $2",
                    connector_id, tenant_id,
                )
        except Exception:  # noqa: BLE001 — counter update must never wedge the sink
            pass

    async def _clear_persist_failed(self, connector_id, tenant_id) -> None:
        """Zero fusion_persist_failed after a durable write — fail-soft.

        Mirrors ``error_count`` clearing on a successful connector poll so the
        Connectors UI does not keep a stale orange badge after the sink has
        recovered (e.g. leftover counts from the historical $5::text mismatch).
        """
        if connector_id is None:
            return
        pool = await self._ensure_pool()
        if pool is None:
            return
        try:
            async with pool.acquire() as conn:
                await conn.execute(
                    "UPDATE connectors SET fusion_persist_failed = 0,"
                    " updated_at = NOW()"
                    " WHERE id = $1 AND tenant_id = $2 AND fusion_persist_failed <> 0",
                    connector_id, tenant_id,
                )
        except Exception:  # noqa: BLE001 — counter update must never wedge the sink
            pass

    async def lookup_dedup(self, tenant_id, fingerprint: str) -> str | None:
        """Return the existing alert id for this tenant+fingerprint, if any."""
        if not fingerprint:
            return None
        pool = await self._ensure_pool()
        if pool is None:
            return None
        row = await pool.fetchrow(
            "SELECT id::text AS id FROM alerts WHERE tenant_id = $1 AND dedup_hash = $2::text LIMIT 1",
            tenant_id,
            fingerprint,
        )
        return str(row["id"]) if row else None

    async def lookup_display_duplicate(
        self,
        tenant_id,
        *,
        title: str,
        severity: str,
        rule_id: str | None,
        rule_name: str | None,
        hosts: list[str],
    ) -> str | None:
        """Return an existing alert id that matches the Funnel display key.

        Aligns with ``exact_dedupe.alert_display_key`` (title + severity + rule
        + affected_hosts). Ignores ``source_event_ids`` so ESCU re-fires for the
        same host collapse into one row.
        """
        if not title:
            return None
        pool = await self._ensure_pool()
        if pool is None:
            return None
        rule = (rule_id or rule_name or "").strip()
        try:
            row = await pool.fetchrow(
                """
                SELECT id::text AS id
                  FROM alerts
                 WHERE tenant_id = $1
                   AND lower(title) = lower($2)
                   AND lower(severity) = lower($3)
                   AND lower(COALESCE(NULLIF(rule_id, ''), NULLIF(rule_name, ''), ''))
                       = lower($4)
                   AND COALESCE(affected_hosts, '[]'::jsonb) = $5::jsonb
                 ORDER BY created_at ASC
                 LIMIT 1
                """,
                tenant_id,
                title.strip(),
                severity.strip(),
                rule,
                json.dumps(hosts),
            )
        except Exception as exc:  # noqa: BLE001 — schema drift must not block insert
            logger.debug("alert_sink.display_lookup_failed", error=str(exc))
            return None
        return str(row["id"]) if row else None

    async def touch_duplicate(
        self,
        tenant_id,
        fingerprint: str,
        *,
        event_time=None,
        original_id: str | None = None,
    ) -> bool:
        """Bump ``last_seen`` and ``occurrence_count`` on an existing alert group.

        Preserves the original row and evidence; does not insert a new alert.
        Fail-soft when the column is missing (pre-migration) or DB is down.
        """
        if not fingerprint:
            return False
        pool = await self._ensure_pool()
        if pool is None:
            return False
        try:
            async with pool.acquire() as conn:
                row = await conn.fetchrow(
                    """
                    UPDATE alerts
                       SET last_seen = GREATEST(
                               COALESCE(last_seen, event_time, created_at),
                               COALESCE($3::timestamptz, NOW())
                           ),
                           occurrence_count = COALESCE(occurrence_count, 1) + 1,
                           updated_at = NOW()
                     WHERE tenant_id = $1
                       AND (
                             dedup_hash = $2::text
                          OR ($4::uuid IS NOT NULL AND id = $4::uuid)
                       )
                    RETURNING id
                    """,
                    tenant_id,
                    fingerprint,
                    event_time,
                    UUID(original_id) if original_id else None,
                )
            return row is not None
        except Exception as exc:  # noqa: BLE001 — pre-migration or transient
            logger.debug("alert_sink.touch_duplicate_failed", error=str(exc))
            return False
