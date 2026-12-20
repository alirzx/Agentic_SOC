"""Synthetic producer-to-preview-to-receipt coverage without services."""

import json
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest

from app.services.tkg import derived, worker


def synthetic_record():
    decision, alert = (str(uuid4()) for _ in range(2))
    return {"decision_id": decision, "alert_row_id": alert, "investigation_run_id": str(uuid4()),
            "agent_id": "auto_triage:deterministic", "verdict": "needs_review", "confidence": 0,
            "confidence_semantics": "soc_reported_score_0_1", "decided_at": "2026-11-30T10:00:00Z"}


@pytest.mark.asyncio
async def test_freeze_and_replay_through_shared_worker(monkeypatch):
    record = synthetic_record()
    tenant, kb, source = uuid4(), uuid4(), uuid4()
    binding = SimpleNamespace(tenant_id=tenant, kb_id=kb, source_id=source,
        tkg_tenant="fixture", source_system="splunk", source_instance="scope",
        origin=lambda: "https://tkg.invalid", credential=lambda _: "fixture-only")
    monkeypatch.setattr(worker.Binding, "from_row", lambda *_: binding)
    row = {"record_kind": "triage_decision", "record_id": record["decision_id"], "part": 0,
           "tenant_id": tenant, "delivery": uuid4(), "snapshot": json.dumps(record), "payload": None, "attempts": 0}
    frozen = derived.freeze(row)
    conn = SimpleNamespace(
        transaction=MagicMock(return_value=AsyncMock()),
        fetchrow=AsyncMock(side_effect=[row, {**row, "snapshot": None, "payload": frozen, "attempts": 1}]),
        execute=AsyncMock(return_value="UPDATE 1"),
        fetchval=AsyncMock(return_value=True),
    )
    receipt = str(uuid4())
    seen = []

    def handle(request):
        seen.append(request.content)
        if request.url.path.endswith("/preview"):
            return httpx.Response(200, json={
                "schema_version": "soorin.ingestion-preview.v1", "persistent_writes": False,
                "knowledge_base_id": str(kb), "source_id": str(source),
                "canonical_event": {
                    "source_record_id": record["decision_id"], "event_type": "triage_decision",
                    "tenant_id": "fixture", "source_system": "splunk", "source_instance": "scope",
                    "curated_payload_version": "agentic-soc.triage-result.v1",
                },
            })
        return httpx.Response(200, json={"schema_version": "soorin.ingestion-receipt.v1",
                                        "receipt_id": receipt, "status": "submitted"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as http:
        for _ in range(2):
            assert await worker.deliver(conn, http, derived_lane=True)
    assert seen == [frozen] * 4
    assert "b.derived_knowledge" in conn.fetchval.await_args.args[0]
    assert conn.execute.await_args.args[2] == "pending_materialization"


@pytest.mark.parametrize("kind", ["triage_decision", "case_record"])
def test_actual_adjacent_adapter_accepts_the_frozen_record(monkeypatch, kind):
    checkout = os.getenv("TKG_DERIVED_TEST_CHECKOUT")
    if not checkout:
        pytest.skip("requires the coordinated TKG branch checkout")
    monkeypatch.syspath_prepend(checkout)
    from soorin.ops.http_adapter import normalize

    triage = synthetic_record()
    if kind == "triage_decision":
        record, record_id = triage, triage["decision_id"]
    else:
        record_id = str(uuid4())
        record = {"case_id": record_id, "revision_id": str(uuid4()), "member_alert_ids": [triage["alert_row_id"]],
                  "created_at": triage["decided_at"], "observed_at": triage["decided_at"], "part": 0, "part_count": 1,
                  "alert_count": 1, "binding_alert_count": 1}
    row = {"record_kind": kind, "record_id": record_id, "part": 0, "snapshot": record}
    frozen = derived.freeze(row)
    event = normalize({**json.loads(frozen), "tenant_id": "fixture", "source_system": "splunk", "source_instance": "scope"})
    profile, event_type, source_record = derived.source_identity(row)
    assert event["canonical_event"]["event_type"] == event_type
    assert event["canonical_event"]["source_record_id"] == source_record
    assert event["canonical_event"]["curated_payload_version"] == profile


def test_migration_captures_only_durable_events_and_defers_membership():
    sql = (Path(__file__).resolve().parents[3] / "migrations/098_tkg_derived_knowledge.sql").read_text()
    assert "AFTER INSERT ON investigation_events" in sql
    assert sql.count("DEFERRABLE INITIALLY DEFERRED") == 2
    assert "a.case_id IS NULL AND a.id=ANY(case_row.alert_ids)" in sql
    assert "a.tenant_id=workspace" in sql
    assert "analysis_scope" not in sql
    assert "alert.state='bound'" in derived.CLAIM
