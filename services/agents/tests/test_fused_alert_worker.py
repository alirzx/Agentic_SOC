"""Phase B1 — auto-triage worker tests.

Proves every fused alert is auto-triaged (deterministically, no LLM key — the
copilot / air-gapped / CI default), that triage is READ-ONLY (no response is
ever dispatched; proposed actions require approval), that the cost governor's
dedup + circuit-breaker paths are honored, and that state-mapping + fail-soft
behavior hold.
"""

from __future__ import annotations

import uuid

import pytest
from app.core.cost_governor import Decision, GovernorDecision
from app.workers import fused_alert_consumer as worker_mod
from app.workers.fused_alert_consumer import FusedAlertTriageWorker, build_state

pytestmark = pytest.mark.asyncio

TENANT = "11111111-1111-1111-1111-111111111111"


def _fused(**alert_overrides) -> dict:
    alert = {
        "id": "22222222-2222-2222-2222-222222222222",
        "tenant_id": TENANT,
        "title": "Credential dumping via LSASS access",
        "severity": "critical",
        "hostname": "WIN-DC01",
        "username": "svc-backup",
        "src_ip": "10.20.30.40",
        "mitre_techniques": ["T1003"],
        "risk_score": 0.9,
        "raw_event": {"a": 1},
    }
    alert.update(alert_overrides)
    return {
        "id": "22222222-2222-2222-2222-222222222222",
        "tenant_id": TENANT,
        "incident_id": "33333333-3333-3333-3333-333333333333",
        "fusion_decision": "new_incident",
        "confidence_score": 0.8,
        "narrative": "Fusion correlated 3 signals.",
        "alert": alert,
    }


@pytest.fixture(autouse=True)
def _no_ledger_db(monkeypatch):
    # No DB in unit tests: the durable persist path no-ops. Stub it explicitly
    # so a stray DATABASE_URL in the CI env can't make tests hit a real DB.
    async def _noop(*args, **kwargs):  # noqa: ANN002, ANN003
        return None

    async def _persist_noop(*args, **kwargs):  # noqa: ANN002, ANN003
        return False

    monkeypatch.setattr(worker_mod.ledger_module, "start_run", _noop)
    monkeypatch.setattr(worker_mod.ledger_module, "complete_run", _noop)
    monkeypatch.setattr(worker_mod.ledger_module, "persist_auto_triage", _persist_noop)
    # Force the deterministic path unless a test overrides (no LLM key in CI).
    monkeypatch.setenv("AISOC_DETERMINISTIC", "0")
    # Escalation runs the full graph (external calls); off by default in unit
    # tests — the dedicated escalation tests enable it and stub run_escalation.
    monkeypatch.setenv("AISOC_AGENT_ESCALATE_TO_GRAPH", "0")


def _worker() -> FusedAlertTriageWorker:
    return FusedAlertTriageWorker(bootstrap_servers="unused")


@pytest.mark.parametrize("available", [True, False])
async def test_kafka_poison_commit_requires_durable_dlq(monkeypatch, available):
    from types import SimpleNamespace

    import aiokafka

    order = []

    class Consumer:
        def __init__(self, topic, **config):
            assert config["auto_offset_reset"] == "earliest"
            assert not config["enable_auto_commit"]

        async def start(self):
            pass

        async def __aiter__(self):
            yield SimpleNamespace(value=b"invalid", topic="fused", partition=3, offset=17)

        async def commit(self, offsets):
            assert offsets == {aiokafka.TopicPartition("fused", 3): 18}
            order.append("commit")

        async def stop(self):
            pass

    async def dlq(message, **kwargs):
        assert message == {"topic": "fused", "partition": 3, "offset": 17}
        order.append("dlq")
        if not available:
            raise RuntimeError("unavailable")

    worker = _worker()
    monkeypatch.setenv("KAFKA_AUTO_OFFSET_RESET", "earliest")
    monkeypatch.setattr(aiokafka, "AIOKafkaConsumer", Consumer)
    monkeypatch.setattr(worker, "_send_to_dlq", dlq)
    if available:
        await worker.start()
    else:
        with pytest.raises(RuntimeError, match="unavailable"):
            await worker.start()
    assert order == (["dlq", "commit"] if available else ["dlq"])


async def test_kafka_supervisor_rejoins_after_commit_failure(monkeypatch):
    from aiokafka.errors import CommitFailedError

    worker = _worker()
    events = []

    async def start():
        events.append("join")
        if events == ["join"]:
            raise CommitFailedError()

    async def sleep(delay):
        events.append(delay)

    monkeypatch.setattr(worker, "start", start)
    monkeypatch.setattr(worker_mod.asyncio, "sleep", sleep)
    await worker.supervise()
    assert events == ["join", 1.0, "join"]


async def test_real_kafka_acknowledges_poison_before_committing(monkeypatch):
    import asyncio
    import contextlib
    import json
    import os

    from aiokafka import AIOKafkaConsumer, AIOKafkaProducer, TopicPartition
    from aiokafka.admin import AIOKafkaAdminClient, NewTopic

    bootstrap = os.getenv("AISOC_TEST_KAFKA_BOOTSTRAP")
    if not bootstrap:
        pytest.skip("requires a disposable Kafka broker")
    suffix = uuid.uuid4().hex
    topic, dlq = f"s4-fused-{suffix}", f"s4-dlq-{suffix}"
    group = f"s4-triage-{suffix}"
    monkeypatch.setenv("KAFKA_AUTO_OFFSET_RESET", "earliest")
    worker = FusedAlertTriageWorker(bootstrap_servers=bootstrap, topic=topic, group_id=group)
    worker._dlq_topic = dlq

    admin = AIOKafkaAdminClient(bootstrap_servers=bootstrap)
    try:
        await admin.start()
        await admin.create_topics([NewTopic(name, 1, 1) for name in (topic, dlq)])
        try:
            async with AIOKafkaProducer(bootstrap_servers=bootstrap, acks="all") as producer:
                await producer.send_and_wait(topic, b"malformed synthetic envelope")
            task = asyncio.create_task(worker.start())
            try:
                async with AIOKafkaConsumer(dlq, bootstrap_servers=bootstrap, auto_offset_reset="earliest") as errors:
                    record = json.loads((await asyncio.wait_for(errors.getone(), 15)).value)
                    assert record["failure_stage"] == "decode"
                    assert record["original"] == {"topic": topic, "partition": 0, "offset": 0}
                async with asyncio.timeout(10):
                    while await worker._consumer.committed(TopicPartition(topic, 0)) != 1:
                        await asyncio.sleep(0.05)
            finally:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
        finally:
            await admin.delete_topics([topic, dlq])
    finally:
        await admin.close()


# ── state mapping ─────────────────────────────────────────────────────────────


async def test_build_state_maps_fused_alert():
    state = build_state(_fused())
    assert str(state.tenant_id) == TENANT
    assert "Credential dumping" in state.alert_summary
    assert state.raw_alert["hostname"] == "WIN-DC01"
    assert state.raw_alert["mitre_techniques"] == ["T1003"]


async def test_build_state_rejects_non_alert():
    assert build_state({"tenant_id": TENANT}) is None
    assert build_state("nope") is None


async def test_evidence_signature_splits_live_outcomes():
    ok = build_state(_fused(llm_payload={"alert_fields": {"status_code": 200}}))
    fail = build_state(_fused(llm_payload={"alert_fields": {"status_code": 404}}))

    assert ok is not None
    assert fail is not None
    assert worker_mod.evidence_signature(ok) != worker_mod.evidence_signature(fail)


async def test_evidence_signature_keeps_same_outcome_stable():
    first = build_state(_fused(llm_payload={"alert_fields": {"status_code": 200}}))
    # Retransmission can change the row ID and numeric representation.
    duplicate = build_state(_fused(id="44444444-4444-4444-4444-444444444444",
                                   llm_payload={"alert_fields": {"status_code": "200"}}))
    accepted = build_state(_fused(llm_payload={"alert_fields": {"status_code": 202}}))

    assert first is not None
    assert duplicate is not None
    assert accepted is not None
    # Accepted for processing is distinct from a completed request.
    assert worker_mod.evidence_signature(first) != worker_mod.evidence_signature(accepted)
    assert worker_mod.evidence_signature(first) == worker_mod.evidence_signature(duplicate)


# ── auto-triage (deterministic default) ──────────────────────────────────────


async def test_every_alert_is_triaged_deterministically_without_llm(monkeypatch):
    # No LLM key => deterministic tier.
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=False))
    result = await _worker().triage(_fused())
    assert result is not None
    assert result["tier"] == "deterministic"
    assert result["verdict"] is not None
    assert result["confidence"] >= 0.0


async def test_triage_is_read_only_no_response_dispatched(monkeypatch):
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=False))
    result = await _worker().triage(_fused())
    # Copilot default: never dispatches a response; a critical alert proposes an
    # isolate_host action but it REQUIRES approval.
    assert result["response_dispatched"] is False
    assert any(a["action_type"] == "isolate_host" and a["requires_approval"] for a in result["proposed_actions"])


async def test_auto_triage_does_not_invoke_playbook_engine():
    """Feature 10: triage worker must stay separate from Playbook execution."""
    import inspect

    source = inspect.getsource(worker_mod)
    assert "PlaybookEngine" not in source
    assert "playbook.engine" not in source
    assert "run_playbook" not in source


async def test_deterministic_mode_forces_deterministic_even_with_key(monkeypatch):
    monkeypatch.setenv("AISOC_DETERMINISTIC", "1")
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=True))
    result = await _worker().triage(_fused())
    assert result["tier"] == "deterministic"


# ── cost governor integration ────────────────────────────────────────────────


async def test_dedup_cache_short_circuits(monkeypatch):
    cached = GovernorDecision(
        decision=Decision.DEDUPLICATED,
        reason="dup",
        remaining_usd=10.0,
        cached_verdict={"verdict": "true_positive", "confidence": 0.91},
    )
    monkeypatch.setattr(worker_mod, "get_governor", lambda: _FakeGovernor(cached))
    result = await _worker().triage(_fused())
    assert result["tier"] == "cached"
    assert result["verdict"] == "true_positive"
    assert result["confidence"] == 0.91


async def test_circuit_open_forces_deterministic(monkeypatch):
    open_decision = GovernorDecision(decision=Decision.CIRCUIT_OPEN, reason="budget", remaining_usd=0.0)
    monkeypatch.setattr(worker_mod, "get_governor", lambda: _FakeGovernor(open_decision))
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=True))
    result = await _worker().triage(_fused())
    assert result["tier"] == "deterministic"


# ── #571: durable verdict, typed fallback, idempotency, DLQ ──────────────────


async def test_llm_failure_falls_back_to_deterministic_non_null_verdict(monkeypatch):
    # An LLM error must NOT produce a null verdict: the worker falls back to
    # deterministic triage (which always yields a verdict).
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=True))
    monkeypatch.setenv("AISOC_DETERMINISTIC", "0")

    async def _raise(_state):
        raise RuntimeError("llm timeout")

    monkeypatch.setattr(worker_mod, "run_auto_triage", _raise)
    result = await _worker().triage(_fused())
    assert result["tier"] == "deterministic"
    assert result["verdict"] is not None


async def test_null_verdict_defaults_to_needs_review(monkeypatch):
    # Even if a triage path leaves the verdict unset, we never complete null —
    # fail safe to needs_review (escalated, not auto-closed).
    monkeypatch.setenv("AISOC_DETERMINISTIC", "1")
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=True))

    async def _null(state):
        state.verdict = None
        return state

    monkeypatch.setattr(worker_mod, "run_triage", _null)
    result = await _worker().triage(_fused())
    assert result["verdict"] == "needs_review"


async def test_deterministic_run_id_is_idempotent():
    # Same alert + workflow version ⇒ same run_id, so replays don't duplicate.
    a = build_state(_fused())
    b = build_state(_fused())
    assert a.run_id == b.run_id
    # A different alert id yields a different run.
    c = build_state(_fused() | {"id": "44444444-4444-4444-4444-444444444444", "alert_row_id": "44444444-4444-4444-4444-444444444444"})
    assert c.run_id != a.run_id


async def test_persist_failure_is_retried_then_dead_lettered(monkeypatch):
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=False))

    async def _boom(*args, **kwargs):  # noqa: ANN002, ANN003
        raise worker_mod.ledger_module.LedgerPersistError("db down")

    monkeypatch.setattr(worker_mod.ledger_module, "persist_auto_triage", _boom)

    sent: list[tuple[str, dict]] = []

    class _FakeProducer:
        async def send_and_wait(self, topic, value):  # noqa: ANN001
            sent.append((topic, value))

    worker = FusedAlertTriageWorker(bootstrap_servers="unused", max_attempts=2)
    monkeypatch.setattr(worker, "_retry_backoff", lambda attempt: 0.0)

    async def _fake_producer():
        return _FakeProducer()

    monkeypatch.setattr(worker, "_ensure_producer", _fake_producer)

    ok = await worker._process_with_retry(_fused())
    assert ok is False  # exhausted retries → dead-lettered
    assert len(sent) == 1
    topic, record = sent[0]
    assert topic.endswith(".dlq")
    assert record["failure_stage"] == "persist"
    assert record["attempts"] == 2
    assert record["alert_id"] == "22222222-2222-2222-2222-222222222222"


async def test_successful_triage_returns_true_and_commits(monkeypatch):
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=False))
    worker = FusedAlertTriageWorker(bootstrap_servers="unused", max_attempts=2)
    # persist_auto_triage is stubbed to no-op by the autouse fixture.
    assert await worker._process_with_retry(_fused()) is True


# ── #569: escalation into the full investigation graph ───────────────────────


async def test_non_auto_closed_alert_escalates_to_full_graph(monkeypatch):
    # A critical cred-dump triages to a non-benign verdict (not auto-closed) →
    # it must enter the full investigation graph.
    monkeypatch.setenv("AISOC_AGENT_ESCALATE_TO_GRAPH", "1")
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=False))
    called: dict = {}

    async def _fake_escalation(state, **kwargs):  # noqa: ANN003
        called["state"] = state
        return state

    monkeypatch.setattr(worker_mod, "run_escalation", _fake_escalation)
    result = await _worker().triage(_fused())
    assert result["verdict"] not in ("false_positive", "benign", "benign_true_positive")
    assert "state" in called  # escalation ran


async def test_high_confidence_auto_closed_does_not_escalate(monkeypatch):
    # A high-confidence FP that auto-closed must terminate WITHOUT enrichment.
    monkeypatch.setenv("AISOC_AGENT_ESCALATE_TO_GRAPH", "1")
    monkeypatch.setenv("AISOC_DETERMINISTIC", "1")
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=True))

    async def _auto_closed(state):
        state.verdict = "false_positive"
        state.status = worker_mod.AgentStatus.COMPLETED
        return state

    monkeypatch.setattr(worker_mod, "run_triage", _auto_closed)
    calls = {"n": 0}

    async def _fake_escalation(state, **kwargs):  # noqa: ANN003
        calls["n"] += 1
        return state

    monkeypatch.setattr(worker_mod, "run_escalation", _fake_escalation)
    await _worker().triage(_fused())
    assert calls["n"] == 0


async def test_escalation_can_be_disabled_by_flag(monkeypatch):
    monkeypatch.setenv("AISOC_AGENT_ESCALATE_TO_GRAPH", "0")
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=False))
    calls = {"n": 0}

    async def _fake_escalation(state, **kwargs):  # noqa: ANN003
        calls["n"] += 1
        return state

    monkeypatch.setattr(worker_mod, "run_escalation", _fake_escalation)
    await _worker().triage(_fused())
    assert calls["n"] == 0


# ── fail-soft ─────────────────────────────────────────────────────────────────


async def test_unprocessable_message_returns_none():
    assert await _worker().triage({"garbage": True}) is None


async def test_worker_enabled_flag(monkeypatch):
    monkeypatch.delenv("KAFKA_BOOTSTRAP_SERVERS", raising=False)
    assert worker_mod.worker_enabled() is False
    monkeypatch.setenv("KAFKA_BOOTSTRAP_SERVERS", "kafka:9092")
    assert worker_mod.worker_enabled() is True
    monkeypatch.setenv("AISOC_AGENT_KAFKA_DISABLE", "1")
    assert worker_mod.worker_enabled() is False


# ── helpers ───────────────────────────────────────────────────────────────────


def _fake_llm_config(*, allowed: bool):
    class _Cfg:
        def __init__(self) -> None:
            self.allowed = allowed
            self.api_key = "sk-test" if allowed else None
            self.base_url = None
            self.model = "gpt-4o-mini"

    async def _resolve(_tenant):  # noqa: ANN001
        return _Cfg()

    return _resolve


class _FakeGovernor:
    def __init__(self, decision: GovernorDecision) -> None:
        self._decision = decision

    def evidence_fingerprint(self, tenant_id, alert):  # noqa: ANN001, ARG002
        return "fp-" + str(uuid.uuid4())

    def check(self, tenant_id, fingerprint):  # noqa: ANN001, ARG002
        return self._decision


@pytest.mark.asyncio
async def test_canonical_replay_reuses_durable_verdict_without_provider(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock, MagicMock

    worker = _worker()
    conn = SimpleNamespace(transaction=MagicMock(return_value=AsyncMock()))
    pool = SimpleNamespace(acquire=MagicMock(return_value=AsyncMock()))
    pool.acquire.return_value.__aenter__.return_value = conn
    monkeypatch.setattr(worker_mod.ledger_module, "get_pool", AsyncMock(return_value=pool))
    lock = AsyncMock(return_value=True)
    monkeypatch.setattr(worker_mod.ledger_module, "lock_canonical_triage", lock)
    provider = AsyncMock(side_effect=AssertionError("provider must not run"))
    monkeypatch.setattr(worker, "_triage", provider)
    result = await worker.triage({"canonical_content_version": "splunk-content-v1",
                                  "alert_row_id": "00000000-0000-0000-0000-000000000001",
                                  "tenant_id": "00000000-0000-0000-0000-000000000002"})
    assert result["reason"] == "canonical_verdict_already_persisted"
    lock.assert_awaited_once()
    provider.assert_not_awaited()


async def test_coordinator_hands_off_without_inline_escalation(monkeypatch):
    from unittest.mock import AsyncMock

    monkeypatch.setenv("AISOC_AGENT_ESCALATE_TO_GRAPH", "1")
    monkeypatch.setenv("AISOC_INVESTIGATION_COORDINATOR_ENABLED", "true")
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=False))
    monkeypatch.setenv("AISOC_INVESTIGATION_WORKSPACES", '{"' + TENANT + '":"coordinate"}')
    persist = AsyncMock(return_value=True)
    inline = AsyncMock()
    monkeypatch.setattr(worker_mod.ledger_module, "persist_auto_triage", persist)
    monkeypatch.setattr(worker_mod, "run_escalation", inline)
    await _worker().triage(_fused())
    assert persist.await_args.kwargs["coordinate"]
    inline.assert_not_awaited()
