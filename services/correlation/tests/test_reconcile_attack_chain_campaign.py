from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from app.scripts.reconcile_attack_chain_campaign import detect_live_attack_chain, reconcile
from app.services.engine import build_attack_chain_hint


def test_detect_live_attack_chain_requires_batch_and_chain_diversity() -> None:
    winners = [
        {
            "id": f"alert-{index}",
            "rule_name": f"rule-{index % 8}",
            "mitre_techniques": [f"T10{index % 8}", f"T20{index % 4}"],
            "created_at": datetime(2026, 11, 27, 18, 14, index % 3, tzinfo=UTC),
            "event_time": datetime(2026, 11, 25, 6, 20, tzinfo=UTC) + timedelta(seconds=index * 180),
        }
        for index in range(24)
    ]

    hint = detect_live_attack_chain(winners)

    assert hint is not None
    assert hint["campaign_key"].startswith("attack-chain|ingest-batch:")

    canonical = build_attack_chain_hint(
        member_count=24,
        reliable_count=24,
        lineage_pair_count=1,
        event_span_seconds=hint["event_span_seconds"],
        rule_count=hint["rule_count"],
        technique_count=hint["technique_count"],
        enforce_rule_technique_minima=True,
    )
    assert canonical is not None
    assert canonical["rule_count"] == hint["rule_count"]
    assert canonical["technique_count"] == hint["technique_count"]


def test_reconcile_execute_is_rejected_before_database_access(monkeypatch) -> None:
    monkeypatch.delenv("DATABASE_URL", raising=False)

    with pytest.raises(RuntimeError, match="destructive reconcile execution is disabled"):
        asyncio.run(reconcile(uuid.uuid4(), execute=True))


def test_detect_live_attack_chain_rejects_sparse_data() -> None:
    winners = [
        {
            "id": "a",
            "rule_name": "one",
            "mitre_techniques": ["T1003"],
            "created_at": datetime(2026, 11, 27, 18, 14, tzinfo=UTC),
            "event_time": datetime(2026, 11, 25, 6, 20, tzinfo=UTC),
        }
    ]

    assert detect_live_attack_chain(winners) is None
