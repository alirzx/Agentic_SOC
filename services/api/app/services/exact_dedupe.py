"""LEGACY RETIREMENT: exact case merge/delete is explicit opt-in only.

Automatic case creation and membership belong to `services/correlation`. Alert
soft-dedup remains compatible, while exact case merge/delete mutations require
`AISOC_CORRELATION_CASE_WRITER_ONLY=0` plus `AISOC_AGENT_AUTO_CASE=1`.

CASE KIND (not creation): merges/deletes duplicate cases; it never opened one.
Case merge/delete stays retired. Alert soft-dedup remains, and the correlation
engine keeps dedup losers as hidden occurrences of canonical winners, never as case members or independent evidence.

Collapse repeated logical alerts and cases within a tenant.

Layer-2 (``AISOC_ALERT_DEDUP_V2``, default on): entity-aware
``alert_logical_key`` — excludes severity/disposition; different hosts/users
stay separate; configurable time window (default 15m). Occurrences are
preserved (``canonical_alert_id``, ``alert_occurrences`` when available).

Legacy display fingerprint (``alert_display_key``) remains for shadow mode and
when V2 is disabled.

Cases from the agentic funnel that share title+severity are still hard-merged.
Alerts already linked to a Case keep their membership during deduplication.
Unlinked alerts may have legacy Case cleanup applied in display-fingerprint mode.

LIFECYCLE STATUS IS NOT PART OF THE DEDUPE KEY (see
``docs/plans/REPORT-20261220-alerts-grouping-dedupe-fa.md``):

* Do NOT add ``status`` or ``correlation_decision_reason`` to the SELECT/key
  input of ``alert_logical_key`` / ``_outcome_discriminator``. Both are
  row-level triage state; including them split identical observations (Ngrok
  bug: ``status=new`` vs ``in_progress`` produced different keys).
* ``status`` is selected only so ``merged_alert_status`` can keep the most
  active lifecycle state on the dedupe winner after grouping. Keep that merge
  step and its guard test ``test_dedupe_winner_keeps_most_active_status``.
"""

from __future__ import annotations

import json
import os
import re
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

_AGENTIC_CREATORS = ("agentic-funnel", "agentic-funnel-backfill")


def legacy_case_mutations_enabled() -> bool:
    """Legacy exact-dedupe case mutation opt-in."""
    writer_only = os.getenv("AISOC_CORRELATION_CASE_WRITER_ONLY", "1").strip().lower()
    if writer_only not in {"0", "false", "no", "off"}:
        return False
    return os.getenv("AISOC_AGENT_AUTO_CASE", "0").strip().lower() not in {
        "0",
        "false",
        "no",
        "off",
    }
_PRIMARY_ALERT_RE = re.compile(
    r"Primary alert:\s*[0-9a-fA-F-]{36}",
    re.IGNORECASE,
)
_LINKED_COUNT_RE = re.compile(r"Linked alerts:\s*\d+", re.IGNORECASE)
_CONF_RE = re.compile(r"confidence=\d+(?:\.\d+)?", re.IGNORECASE)
_DELETE_CHUNK = 400
_DEFAULT_WINDOW_SECONDS = 900


def _dedup_flags() -> tuple[bool, bool, int]:
    """Return (v2_enabled, shadow, window_seconds)."""
    try:
        from app.core.config import get_settings

        settings = get_settings()
        v2 = bool(getattr(settings, "AISOC_ALERT_DEDUP_V2", True))
        shadow = bool(getattr(settings, "AISOC_DEDUP_SHADOW", False))
        window = int(
            getattr(settings, "AISOC_ALERT_DEDUP_WINDOW_SECONDS", _DEFAULT_WINDOW_SECONDS)
            or _DEFAULT_WINDOW_SECONDS
        )
        return v2, shadow, max(1, window)
    except Exception:  # noqa: BLE001 — tests without settings
        return True, False, _DEFAULT_WINDOW_SECONDS


def should_delete_fragmented_case(canonical_member_count: int) -> bool:
    """Retired: exact dedupe never deletes or empties a Case.

    Case lifecycle belongs to `services/correlation`; a Case with fewer than two
    canonical members is flagged for review, never removed.
    """
    del canonical_member_count
    return False


def normalize_case_description(description: str | None, *, created_by: str | None) -> str:
    """Strip per-run noise so identical agentic cases share one fingerprint."""
    body = (description or "").strip()
    creator = (created_by or "").strip().lower()
    if creator in _AGENTIC_CREATORS or creator.startswith("agentic-funnel"):
        body = _PRIMARY_ALERT_RE.sub("Primary alert: <id>", body)
        body = _LINKED_COUNT_RE.sub("Linked alerts: N", body)
        body = _CONF_RE.sub("confidence=<n>", body)
        body = re.sub(r"\s+", " ", body).strip()
    return body


def case_content_key(
    *,
    title: str,
    severity: str,
    description: str | None,
    created_by: str | None,
) -> str:
    """Stable grouping key for exact/near-exact case duplicates."""
    creator = (created_by or "").strip().lower()
    if creator in _AGENTIC_CREATORS or creator.startswith("agentic-funnel"):
        return f"agentic|{title.strip().lower()}|{severity.strip().lower()}"
    norm = normalize_case_description(description, created_by=created_by)
    return f"manual|{title.strip().lower()}|{severity.strip().lower()}|{norm}"


def alert_display_key(row: dict[str, Any]) -> str:
    """Fingerprint of what analysts see as 'the same alert'.

    Ignores ``dedup_hash``, ``source_event_ids``, and per-row entity lists —
    Splunk ESCU re-fires the same rule across hosts / polls while title + rule
    stay identical. Entities are unioned onto the canonical survivor instead
    of keeping the key apart (see ``merge_alert_entities``).
    """
    title = (row.get("title") or "").strip().lower()
    severity = (row.get("severity") or "").strip().lower()
    rule = (
        (row.get("rule_id") or row.get("rule_name") or "").strip().lower()
    )
    disposition = (row.get("disposition") or "").strip().lower()
    return f"display|{title}|{severity}|{rule}|{disposition}"


def merge_alert_entities(rows: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Union hosts / ips / users across a duplicate group (preserve first-seen casing)."""

    def collect(field: str) -> list[str]:
        seen: set[str] = set()
        out: list[str] = []
        for row in rows:
            raw = row.get(field)
            values: list[Any]
            if raw is None:
                values = []
            elif isinstance(raw, list):
                values = raw
            else:
                values = [raw]
            for value in values:
                text_value = str(value).strip()
                if not text_value:
                    continue
                key = text_value.lower()
                if key in seen:
                    continue
                seen.add(key)
                out.append(text_value)
        return out

    return {
        "affected_hosts": collect("affected_hosts"),
        "affected_ips": collect("affected_ips"),
        "affected_users": collect("affected_users"),
    }


def pick_canonical_case(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Prefer most linked alerts, then external activity, then oldest."""

    def sort_key(row: dict[str, Any]) -> tuple:
        alert_n = len(row.get("alert_ids") or [])
        has_ref = 1 if row.get("has_external_ref") else 0
        opened = row.get("opened_at")
        return (-alert_n, -has_ref, opened or 0)

    return sorted(rows, key=sort_key)[0]


def _event_sort_timestamp(value: Any) -> float:
    if value is None:
        return 0.0
    if hasattr(value, "timestamp"):
        try:
            return float(value.timestamp())
        except (TypeError, ValueError, OverflowError):
            return 0.0
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return float(parsed.timestamp())
        except (TypeError, ValueError, OverflowError):
            return 0.0
    try:
        return float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0


def _resolve_canonical_root_from_map(
    alert_id: uuid.UUID,
    pointers: dict[uuid.UUID, uuid.UUID | None],
) -> tuple[uuid.UUID | None, int, int]:
    """Resolve one in-memory canonical chain for deterministic unit testing."""
    current = alert_id
    visited: set[uuid.UUID] = set()
    hops = 0

    for _ in range(64):
        if current in visited:
            raise RuntimeError("canonical alert pointer cycle detected")
        visited.add(current)

        if current not in pointers:
            if hops:
                return None, 0, 1
            return current, 0, 0

        pointer = pointers[current]
        if pointer is None:
            return current, hops, 0

        hops += 1
        current = pointer

    raise RuntimeError("canonical alert pointer chain exceeded maximum depth")


async def _resolve_canonical_root(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    alert_id: uuid.UUID,
) -> tuple[uuid.UUID | None, int, int]:
    """Resolve a live canonical pointer chain and report nested/dangling results."""
    current = alert_id
    visited: set[uuid.UUID] = set()
    hops = 0

    for _ in range(64):
        if current in visited:
            raise RuntimeError("canonical alert pointer cycle detected")
        visited.add(current)

        row = (
            await db.execute(
                text(
                    """
                    SELECT id, canonical_alert_id
                      FROM alerts
                     WHERE tenant_id = :tid AND id = :id
                    """
                ).bindparams(tid=tenant_id, id=current)
            )
        ).mappings().first()

        if not row:
            return None, 0, 1

        pointer = row.get("canonical_alert_id")
        if pointer is None:
            return current, hops, 0

        hops += 1
        current = pointer if isinstance(pointer, uuid.UUID) else uuid.UUID(str(pointer))

    raise RuntimeError("canonical alert pointer chain exceeded maximum depth")


_ALERT_ACTIVE_RANK = {
    "in_progress": 0,
    "investigating": 0,
    "triaging": 1,
    "triaged": 1,
    "new": 2,
    "open": 2,
    "resolved": 3,
    "closed": 4,
    "false_positive": 4,
    "fp": 4,
}


def merged_alert_status(statuses: list[str | None]) -> str | None:
    """Keep the most active lifecycle status when dedupe merges alerts.

    Lifecycle state is merged ON THE WINNER after grouping, never used to
    split groups: ``new`` + ``in_progress`` -> ``in_progress``. Do not remove
    this merge or move ``status`` into the logical key — that regression made
    identical alerts stay separate and is documented in
    ``docs/plans/REPORT-20261220-alerts-grouping-dedupe-fa.md``.
    Guard test: ``test_dedupe_winner_keeps_most_active_status``.
    """
    normalized: list[str] = []
    for value in statuses:
        text = str(value or "").strip().lower()
        if text and text not in normalized:
            normalized.append(text)
    if not normalized:
        return None
    active = [
        status
        for status in normalized
        if status not in {"closed", "resolved", "false_positive", "fp"}
    ]
    pool = active or normalized
    return min(
        pool,
        key=lambda status: _ALERT_ACTIVE_RANK.get(status, _ALERT_ACTIVE_RANK["new"]),
    )


def pick_canonical_alert(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Prefer cased / further-along funnel stage, then oldest created_at."""
    stage_rank = {
        "jira_pushed": 6,
        "ready_for_jira": 5,
        "cased": 4,
        "investigating": 3,
        "triaged": 2,
        "ingested": 1,
        "suppressed": 0,
        "deduplicated": -1,
    }

    def sort_key(row: dict[str, Any]) -> tuple:
        has_case = 1 if row.get("case_id") else 0
        stage = stage_rank.get(str(row.get("funnel_stage") or "ingested"), 1)
        created = row.get("created_at") or row.get("event_time")
        return (-has_case, -stage, _event_sort_timestamp(created))

    return sorted(rows, key=sort_key)[0]


async def _mark_alerts_deduplicated(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    loser_ids: list[uuid.UUID],
    canonical_id: uuid.UUID,
    preserve_case_membership: bool = True,
    logical_key: str | None = None,
    case_id: uuid.UUID | str | None = None,
) -> None:
    """Convert loser rows into hidden canonical occurrences.

    When ``case_id`` is given the losers are members of that Case: they stay
    linked through ``alerts.case_id`` but leave ``aisoc_cases.alert_ids`` and
    are attached to ``case_dedup_witnesses``.
    """
    del preserve_case_membership
    canonical_uuid = uuid.UUID(str(canonical_id))
    loser_ids = list(dict.fromkeys(
        uuid.UUID(str(loser_id))
        for loser_id in loser_ids
        if uuid.UUID(str(loser_id)) != canonical_uuid
    ))
    if not loser_ids:
        return

    if case_id is not None:
        # Transaction-local opt-in for the membership guard trigger.
        await db.execute(
            text("SELECT set_config('aisoc.allow_case_dedupe','on',true)")
        )

    await db.execute(
        text(
            """
            UPDATE alerts
               SET canonical_alert_id = NULL,
                   updated_at = now()
             WHERE tenant_id = :tid AND id = :cid
            """
        ).bindparams(tid=tenant_id, cid=canonical_uuid)
    )

    for i in range(0, len(loser_ids), _DELETE_CHUNK):
        chunk = loser_ids[i : i + _DELETE_CHUNK]
        ids = [uuid.UUID(str(x)) for x in chunk]

        await db.execute(
            text(
                """
                UPDATE alerts
                   SET canonical_alert_id = :cid,
                       alert_dedup_key = COALESCE(:lkey, alert_dedup_key),
                       updated_at = now()
                 WHERE tenant_id = :tid
                   AND canonical_alert_id = ANY(CAST(:ids AS uuid[]))
                """
            ).bindparams(
                tid=tenant_id,
                cid=canonical_uuid,
                ids=ids,
                lkey=logical_key,
            )
        )

        extra = json.dumps(
            [
                "deduplicated",
                f"canonical_alert:{canonical_uuid}",
                f"deduplicated_into:{canonical_uuid}",
                "occurrence_of_logical_alert",
            ]
        )

        await db.execute(
            text(
                """
                                    UPDATE alerts
                   SET funnel_stage = 'deduplicated',
                       canonical_alert_id = :cid,
                       alert_dedup_key = COALESCE(:lkey, alert_dedup_key),
                       tags = COALESCE(tags, '[]'::jsonb) || CAST(:extra AS jsonb),
                       updated_at = now()
                 WHERE tenant_id = :tid
                   AND id = ANY(CAST(:ids AS uuid[]))
                   AND canonical_alert_id IS NULL
                """
            ).bindparams(
                tid=tenant_id,
                cid=canonical_uuid,
                ids=ids,
                lkey=logical_key,
                extra=extra,
            )
        )

        if case_id is not None:
            # Cased losers keep case_id but stop being members: attach them as
            # witnesses of the Case and remove them from the cached alert_ids.
            await db.execute(
                text(
                    """
                    INSERT INTO case_dedup_witnesses (
                        tenant_id, case_id, alert_id, canonical_alert_id,
                        observation_key, attached_by, source
                    )
                    SELECT a.tenant_id,
                           a.case_id,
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
                           'remove-duplicates',
                           'exact-dedupe'
                      FROM alerts a
                     WHERE a.tenant_id = :tid
                       AND a.id = ANY(CAST(:ids AS uuid[]))
                       AND a.case_id IS NOT NULL
                       AND a.canonical_alert_id IS NOT NULL
                    ON CONFLICT (tenant_id, case_id, alert_id) DO NOTHING
                    """
                ).bindparams(tid=tenant_id, ids=ids)
            )
            await db.execute(
                text(
                    """
                    UPDATE aisoc_cases c
                       SET alert_ids = ARRAY(
                             SELECT x
                               FROM unnest(COALESCE(c.alert_ids, '{}'::uuid[])) AS t(x)
                              WHERE NOT (x = ANY(CAST(:ids AS uuid[])))
                           ),
                           updated_at = now()
                     WHERE c.tenant_id = :tid
                       AND c.alert_ids && CAST(:ids AS uuid[])
                    """
                ).bindparams(tid=tenant_id, ids=ids)
            )

        # The observation ledger keeps the loser ids: witnesses attach to it via
        # case_dedup_witnesses. Case alert_ids never contained uncased losers.
        await db.execute(
            text(
                """
                UPDATE alerts
                   SET occurrence_count = COALESCE(occurrence_count, 1) + :n,
                       updated_at = now()
                 WHERE tenant_id = :tid AND id = :cid
                """
            ).bindparams(tid=tenant_id, cid=canonical_uuid, n=len(chunk))
        )
        # Migration 074 columns — best-effort.
        try:
            await db.execute(
                text(
                    """
                    UPDATE alerts
                       SET canonical_alert_id = :cid,
                           alert_dedup_key = COALESCE(:lkey, alert_dedup_key),
                           updated_at = now()
                     WHERE tenant_id = :tid
                       AND id = ANY(CAST(:ids AS uuid[]))
                    """
                ).bindparams(
                    tid=tenant_id, ids=ids, cid=canonical_uuid, lkey=logical_key
                )
            )
            await db.execute(
                text(
                    """
                    UPDATE alerts
                       SET alert_dedup_key = COALESCE(:lkey, alert_dedup_key),
                           updated_at = now()
                     WHERE tenant_id = :tid AND id = :cid
                    """
                ).bindparams(tid=tenant_id, cid=canonical_uuid, lkey=logical_key)
            )
        except Exception:  # noqa: BLE001
            pass
        # Best-effort occurrence rows (table may be absent pre-migration 074).
        try:
            for loser_id in chunk:
                await db.execute(
                    text(
                        """
                        INSERT INTO alert_occurrences (
                            id, tenant_id, alert_id, source_alert_id,
                            source_event_ids, seen_at, occurrence_meta
                        )
                        SELECT
                            :oid,
                            :tid,
                            :cid,
                            :sid,
                            COALESCE(a.source_event_ids, '[]'::jsonb),
                            COALESCE(a.event_time, a.created_at, now()),
                            CAST(:meta AS jsonb)
                          FROM alerts a
                         WHERE a.id = :sid AND a.tenant_id = :tid
                        """
                    ).bindparams(
                        oid=uuid.uuid4(),
                        tid=tenant_id,
                        cid=canonical_uuid,
                        sid=loser_id,
                        meta=json.dumps(
                            {
                                "layer": "alert_dedup_v2",
                                "logical_key": logical_key,
                            }
                        ),
                    )
                )
        except Exception:  # noqa: BLE001 — pre-074 schema
            pass


def _group_alerts_for_dedupe(
    rows: list[dict[str, Any]],
    *,
    v2: bool,
    window_seconds: int,
) -> dict[str, list[dict[str, Any]]]:
    """Build collapse groups: V2 logical key + time window, or legacy display key."""
    from app.services.dedup.alert_identity import (
        alert_logical_key,
        within_dedup_window,
    )

    # Existing dedup witnesses never join a dedupe group. Cased alerts may be
    # grouped, but only with alerts that belong to the same Case: dedup never
    # collapses alerts across different Cases.
    rows = [r for r in rows if not r.get("has_witness")]

    def _scoped_key(row: dict[str, Any], key: str) -> str:
        case_id = row.get("case_id")
        return f"case:{case_id}|{key}" if case_id else key

    groups: dict[str, list[dict[str, Any]]] = {}
    if not v2:
        for r in rows:
            groups.setdefault(_scoped_key(r, alert_display_key(r)), []).append(r)
        return groups

    # V2: bucket by (case scope + logical key), then only collapse members
    # inside the window of the canonical (oldest) row — out-of-window stays
    # independent.
    by_key: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        r = dict(r)
        r["_logical_key"] = alert_logical_key({**r, "tenant_id": r.get("tenant_id")})
        by_key.setdefault(_scoped_key(r, r["_logical_key"]), []).append(r)

    for key, members in by_key.items():
        if len(members) < 2:
            groups[key] = members
            continue
        members_sorted = sorted(
            members,
            key=lambda m: _event_sort_timestamp(
                m.get("created_at") or m.get("event_time")
            ),
        )
        # Greedy window clusters from earliest.
        clusters: list[list[dict[str, Any]]] = []
        for row in members_sorted:
            placed = False
            for cluster in clusters:
                if within_dedup_window(
                    cluster[0], row, window_seconds=window_seconds
                ):
                    cluster.append(row)
                    placed = True
                    break
            if not placed:
                clusters.append([row])
        for idx, cluster in enumerate(clusters):
            groups[f"{key}#w{idx}"] = cluster
    return groups


async def dedupe_exact_alerts(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Soft-collapse repeated logical alerts into the Deduplicated column.

    V2 (default): entity-aware key + time window; preserves canonical winner ownership and occurrence metadata.
    Legacy: title|severity|rule|disposition display key.
    """
    v2, shadow, window_seconds = _dedup_flags()
    rows = (
        await db.execute(
            text(
                """
                -- status is read ONLY so merged_alert_status() can keep the
                -- most active lifecycle state on the winner. It is stripped
                -- from the dedupe key by alert_identity._MUTABLE_ROW_FIELDS.
                -- correlation_decision_reason is intentionally NOT selected:
                -- both are triage state and including them split duplicates
                -- (Ngrok new vs in_progress). See
                -- docs/plans/REPORT-20261220-alerts-grouping-dedupe-fa.md.
                SELECT id, title, severity, disposition, case_id, dedup_hash,
                       rule_id, rule_name, source_event_ids, affected_hosts,
                       affected_ips, affected_users, ai_summary, funnel_stage,
                       created_at, event_time, connector_type, llm_payload,
                       raw_event, enrichment_data, iocs, mitre_tactics,
                       status,
                       EXISTS (
                           SELECT 1 FROM case_dedup_witnesses w
                            WHERE w.tenant_id = alerts.tenant_id
                              AND w.alert_id = alerts.id
                       ) AS has_witness
                  FROM alerts
                 WHERE tenant_id = :tid
                   AND canonical_alert_id IS NULL
                   AND NOT EXISTS (
                       SELECT 1 FROM case_dedup_witnesses w
                        WHERE w.tenant_id = alerts.tenant_id
                          AND w.alert_id = alerts.id
                   )
                   AND COALESCE(funnel_stage, 'ingested') NOT IN ('deduplicated', 'suppressed')
                   AND (
                         case_id IS NOT NULL
                      OR (
                           COALESCE(disposition, '') NOT IN
                               ('false_positive', 'benign', 'benign_true_positive')
                           AND NOT (COALESCE(tags, '[]'::jsonb) @> '["false_positive"]'::jsonb)
                           AND NOT (
                                 jsonb_typeof(COALESCE(tags, '{}'::jsonb)) = 'object'
                             AND COALESCE((tags->>'false_positive')::boolean, false)
                           )
                      )
                   )
                """
            ).bindparams(tid=tenant_id)
        )
    ).mappings().all()

    row_dicts = [{**dict(r), "tenant_id": str(tenant_id)} for r in rows]
    shadow_report: dict[str, Any] | None = None
    if shadow:
        from app.services.dedup.shadow import compare_grouping

        shadow_report = compare_grouping(row_dicts, window_seconds=window_seconds)

    groups = _group_alerts_for_dedupe(
        row_dicts, v2=v2, window_seconds=window_seconds
    )

    collapsed: list[str] = []
    kept: list[str] = []
    case_witnesses_attached = 0
    nested_pointers_relinked = 0
    dangling_pointers = 0
    for members in groups.values():
        by_id: dict[str, dict[str, Any]] = {str(m["id"]): m for m in members}
        unique = list(by_id.values())
        if len(unique) < 2:
            continue
        canonical = pick_canonical_alert(unique)
        kept.append(str(canonical["id"]))
        losers = [m for m in unique if m["id"] != canonical["id"]]
        loser_ids = [m["id"] for m in losers]
        collapsed.extend(str(x) for x in loser_ids)
        if canonical.get("case_id"):
            case_witnesses_attached += len(losers)
        if dry_run:
            continue
        merged = merge_alert_entities(unique)
        # Lifecycle status is merged here, after grouping. Never feed it into
        # the dedupe key: that split identical new/in_progress duplicates.
        winner_status = merged_alert_status([m.get("status") for m in unique])
        await db.execute(
            text(
                """
                UPDATE alerts
                   SET affected_hosts = CAST(:hosts AS jsonb),
                       affected_ips = CAST(:ips AS jsonb),
                       affected_users = CAST(:users AS jsonb),
                       status = COALESCE(:status, status),
                       updated_at = now()
                 WHERE tenant_id = :tid AND id = :cid
                """
            ).bindparams(
                tid=tenant_id,
                cid=canonical["id"],
                hosts=json.dumps(merged["affected_hosts"]),
                ips=json.dumps(merged["affected_ips"]),
                users=json.dumps(merged["affected_users"]),
                status=winner_status,
            )
        )
        logical_key = canonical.get("_logical_key")
        if not logical_key and v2:
            from app.services.dedup.alert_identity import alert_logical_key

            logical_key = alert_logical_key(canonical)

        root_id, nested_delta, dangling_delta = await _resolve_canonical_root(
            db,
            tenant_id=tenant_id,
            alert_id=canonical["id"],
        )
        nested_pointers_relinked += nested_delta
        dangling_pointers += dangling_delta
        if root_id is None:
            raise RuntimeError("dedupe winner is dangling")
        if dangling_delta:
            raise RuntimeError("dedupe winner has dangling canonical pointer")

        await _mark_alerts_deduplicated(
            db,
            tenant_id=tenant_id,
            loser_ids=loser_ids,
            canonical_id=root_id,
            preserve_case_membership=v2,
            logical_key=logical_key if isinstance(logical_key, str) else None,
            case_id=canonical.get("case_id"),
        )

    result: dict[str, Any] = {
        "groups_collapsed": sum(
            1 for m in groups.values() if len({str(x["id"]) for x in m}) >= 2
        ),
        "alerts_deleted": len(collapsed),
        "alerts_deduplicated": len(collapsed),
        "case_witnesses_attached": case_witnesses_attached,
        "alerts_kept": len(kept),
        "deleted_ids": collapsed[:50],
        "dry_run": dry_run,
        "dedup_mode": "v2" if v2 else "legacy_display",
        "window_seconds": window_seconds if v2 else None,
        "nested_pointers_relinked": nested_pointers_relinked,
        "dangling_pointers": dangling_pointers,
    }
    if shadow_report is not None:
        result["shadow"] = shadow_report
    return result


async def dedupe_exact_cases(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Retired: exact case merge/delete moved to the correlation engine.

    Kept as a signature-compatible no-op so rollback flags cannot re-enable
    case deletion or membership unlink mutations.
    """
    del db, tenant_id
    if not dry_run and not legacy_case_mutations_enabled():
        return {
            "ok": False,
            "error": "legacy_writer_disabled",
            "cases_deleted": 0,
            "cases_kept": 0,
            "alerts_relinked_batches": 0,
            "deleted_ids": [],
            "dry_run": dry_run,
        }
    return {
        "ok": False,
        "error": "legacy_case_mutations_retired",
        "cases_deleted": 0,
        "cases_kept": 0,
        "alerts_relinked_batches": 0,
        "deleted_ids": [],
        "dry_run": dry_run,
    }


async def cleanup_fragmented_correlation_cases(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Retired: fragmented Cases are flagged for review, never deleted."""
    del db, tenant_id
    return {
        "cases_checked": 0,
        "invalid_cases": 0,
        "deleted_ids": [],
        "deferred_to_correlation": True,
        "dry_run": dry_run,
    }


async def dedupe_exact(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Run case then alert display-dedupe (cases first so alert_ids stay coherent)."""
    cases = {
        "ok": False,
        "error": "case_mutation_retires_to_correlation_engine",
        "cases_deleted": 0,
        "cases_kept": 0,
        "alerts_relinked_batches": 0,
        "deleted_ids": [],
        "dry_run": dry_run,
    }
    alerts = await dedupe_exact_alerts(db, tenant_id=tenant_id, dry_run=dry_run)
    if not dry_run:
        await db.commit()
    return {"cases": cases, "alerts": alerts, "fragmented_cases": {"deferred_to_correlation": True}}
