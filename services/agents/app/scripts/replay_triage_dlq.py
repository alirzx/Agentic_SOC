"""Replay dead-lettered auto-triage alerts back onto the fused-alert topic.

The auto-triage worker dead-letters an alert after its bounded retries fail
(for example a privacy gateway that rejects the tenant with 403). Once the
cause is fixed, the alerts stay stuck in ``ingested`` until they are replayed.

Inspect first (default is a dry run):

    python -m app.scripts.replay_triage_dlq --tenant <uuid> --since 2026-12-21

Then replay:

    python -m app.scripts.replay_triage_dlq --tenant <uuid> --since 2026-12-21 \
        --error PrivacyConfigurationError --apply

Each alert id is replayed at most once per run (latest DLQ record wins).
"""

from __future__ import annotations

import argparse
import asyncio
import collections
import json
import os
import sys
import uuid
from typing import Any

_DEFAULT_TOPIC = os.getenv("KAFKA_TOPIC_ALERTS_FUSED", "aisoc.alerts.fused")


def _tenant_of(original: dict[str, Any]) -> str:
    alert = original.get("alert") if isinstance(original.get("alert"), dict) else {}
    return str(original.get("tenant_id") or alert.get("tenant_id") or "")


def select_records(
    records: list[dict[str, Any]],
    *,
    tenants: set[str],
    since: str,
    errors: set[str],
) -> dict[str, dict[str, Any]]:
    """Return ``alert_id -> original message`` for DLQ records that match the filters."""
    picked: dict[str, dict[str, Any]] = {}
    for idx, record in enumerate(records):
        original = record.get("original")
        if not isinstance(original, dict) or "raw" in original:
            continue
        if tenants and _tenant_of(original) not in tenants:
            continue
        if since and str(record.get("dead_lettered_at") or "") < since:
            continue
        if errors and str(record.get("error") or "") not in errors:
            continue
        picked[str(record.get("alert_id") or f"record-{idx}")] = original
    return picked


async def _read_dlq(bootstrap: str, topic: str) -> list[dict[str, Any]]:
    from aiokafka import AIOKafkaConsumer  # noqa: PLC0415 — runtime-only dependency

    consumer = AIOKafkaConsumer(
        topic,
        bootstrap_servers=bootstrap,
        group_id=f"aisoc-dlq-replay-{uuid.uuid4()}",
        auto_offset_reset="earliest",
        enable_auto_commit=False,
    )
    await consumer.start()
    records: list[dict[str, Any]] = []
    try:
        for _ in range(20):
            if consumer.assignment():
                break
            await consumer.getmany(timeout_ms=1000)
        partitions = list(consumer.assignment())
        if not partitions:
            return records
        await consumer.seek_to_beginning(*partitions)
        end = await consumer.end_offsets(partitions)
        while True:
            positions = [await consumer.position(tp) for tp in partitions]
            if all(pos >= end[tp] for pos, tp in zip(positions, partitions, strict=True)):
                break
            batch = await consumer.getmany(timeout_ms=2000, max_records=1000)
            if not batch:
                break
            for messages in batch.values():
                for message in messages:
                    try:
                        value = json.loads(message.value)
                    except (ValueError, TypeError, UnicodeError):
                        continue
                    if isinstance(value, dict):
                        records.append(value)
    finally:
        await consumer.stop()
    return records


async def _run(args: argparse.Namespace) -> int:
    bootstrap = args.bootstrap or os.getenv("KAFKA_BOOTSTRAP_SERVERS", "kafka:9092")
    dlq_topic = args.dlq_topic or os.getenv("KAFKA_TOPIC_ALERTS_FUSED_DLQ", f"{args.topic}.dlq")
    records = await _read_dlq(bootstrap, dlq_topic)

    summary = collections.Counter(
        (_tenant_of(r.get("original") or {}), str(r.get("error") or ""), str(r.get("dead_lettered_at") or "")[:10])
        for r in records
    )
    print(f"{len(records)} DLQ record(s) on {dlq_topic}")
    for (tenant, error, day), count in summary.most_common(30):
        print(f"  {count:6d}  tenant={tenant or '-'}  error={error or '-'}  day={day or '-'}")

    picked = select_records(
        records,
        tenants=set(args.tenant or []),
        since=args.since or "",
        errors=set(args.error or []),
    )
    print(f"{len(picked)} unique alert(s) match the filters")
    if not args.apply:
        print("dry run: pass --apply to replay them")
        return 0

    from aiokafka import AIOKafkaProducer  # noqa: PLC0415 — runtime-only dependency

    producer = AIOKafkaProducer(bootstrap_servers=bootstrap, acks="all")
    await producer.start()
    try:
        for original in picked.values():
            await producer.send_and_wait(args.topic, json.dumps(original).encode("utf-8"))
    finally:
        await producer.stop()
    print(f"replayed {len(picked)} alert(s) to {args.topic}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--tenant", action="append", help="tenant UUID to replay (repeatable; default: all)")
    parser.add_argument("--since", help="only records dead-lettered at/after this ISO date or timestamp")
    parser.add_argument("--error", action="append", help="only records with this error type (repeatable)")
    parser.add_argument("--topic", default=_DEFAULT_TOPIC, help="destination topic (default: %(default)s)")
    parser.add_argument("--dlq-topic", default=None, help="DLQ topic (default: <topic>.dlq)")
    parser.add_argument("--bootstrap", default=None, help="Kafka bootstrap servers (default: $KAFKA_BOOTSTRAP_SERVERS)")
    parser.add_argument("--apply", action="store_true", help="actually replay; without it this is a dry run")
    return asyncio.run(_run(parser.parse_args(argv)))


if __name__ == "__main__":
    sys.exit(main())
