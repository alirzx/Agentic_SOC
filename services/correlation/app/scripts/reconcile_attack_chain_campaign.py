"""Preview live attack-chain detection without mutating Cases.

All database access is read-only. The former merge/delete execute path is
blocked so component membership remains owned by the correlation engine.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import uuid
from datetime import UTC, datetime
from typing import Any

import asyncpg


def _coerce_datetime(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            parsed = datetime.fromisoformat(text.replace(" ", "T", 1))
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return None


def _coerce_json_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            return [value] if value.strip() else []
    if isinstance(value, dict):
        value = list(value.keys())
    if not isinstance(value, (list, tuple, set)):
        return [str(value)]
    return [str(item).strip() for item in value if str(item).strip()]


def detect_live_attack_chain(winners: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Preview attack-chain diversity with canonical engine thresholds."""
    from app.services.engine import build_attack_chain_hint, settings

    created_values = [
        parsed
        for row in winners
        if (parsed := _coerce_datetime(row.get("created_at"))) is not None
    ]
    if len(created_values) < 2:
        return None
    if (max(created_values) - min(created_values)).total_seconds() > settings.attack_chain_ingest_window_seconds:
        return None

    rule_names = {
        str(row.get("rule_name") or "").strip()
        for row in winners
        if str(row.get("rule_name") or "").strip()
    }

    techniques: set[str] = set()
    event_values: list[datetime] = []
    for row in winners:
        techniques.update(_coerce_json_list(row.get("mitre_techniques")))
        for key in ("event_time", "first_seen", "last_seen"):
            parsed = _coerce_datetime(row.get(key))
            if parsed:
                event_values.append(parsed)

    if len(event_values) < 2:
        return None

    event_span = (max(event_values) - min(event_values)).total_seconds()
    hint = build_attack_chain_hint(
        member_count=len(winners),
        reliable_count=len(created_values),
        lineage_pair_count=1,
        event_span_seconds=event_span,
        rule_count=len(rule_names),
        technique_count=len(techniques),
        role_family_count=0,
        enforce_rule_technique_minima=True,
    )
    if hint is None:
        return None

    earliest = min(created_values)
    bucket = earliest.replace(
        minute=(earliest.minute // 5) * 5,
        second=0,
        microsecond=0,
    )
    hint["campaign_key"] = f"attack-chain|ingest-batch:{bucket.strftime('%Y%m%dT%H%M%SZ')}"
    hint["winner_count"] = str(len(winners))
    return hint


def normalize_database_url(url: str) -> str:
    if url.startswith("postgresql+asyncpg://"):
        return "postgresql://" + url[len("postgresql+asyncpg://") :]
    return url


async def reconcile(tenant_id: uuid.UUID, execute: bool) -> dict[str, Any]:
    if execute:
        raise RuntimeError(
            "destructive reconcile execution is disabled; use the correlation engine preview only"
        )

    database_url = os.getenv("DATABASE_URL", "")
    if not database_url:
        raise RuntimeError("DATABASE_URL is required")

    connection = await asyncpg.connect(normalize_database_url(database_url))
    try:
        winners = [dict(row) for row in await connection.fetch(
            """
            SELECT id,title,severity,rule_name,mitre_techniques,
                   created_at,event_time,disposition,llm_payload
              FROM alerts
             WHERE tenant_id = $1
               AND funnel_stage IS DISTINCT FROM 'deduplicated'
               AND canonical_alert_id IS NULL
             ORDER BY created_at ASC
            """,
            tenant_id,
        )]
        hint = detect_live_attack_chain(winners)
        return {
            "tenant_id": str(tenant_id),
            "mode": "dry-run",
            "winner_count": len(winners),
            "detected_attack_chain": hint,
            "action": (
                "preview_only: live winners pass canonical attack-chain detector"
                if hint is not None
                else "no_change: live winners did not pass canonical attack-chain thresholds"
            ),
            "writes_performed": 0,
        }
    finally:
        await connection.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Preview canonical attack-chain detection without writes")
    parser.add_argument("--tenant-id", required=True)
    parser.add_argument("--execute", action="store_true", help="Rejected; destructive reconciliation is disabled")
    return parser


async def async_main() -> int:
    args = build_parser().parse_args()
    try:
        tenant_id = uuid.UUID(args.tenant_id)
    except ValueError as exc:
        raise SystemExit("--tenant-id must be a UUID") from exc
    result = await reconcile(tenant_id, args.execute)
    print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    return 0


if __name__ == "__main__":
    asyncio.run(async_main())
