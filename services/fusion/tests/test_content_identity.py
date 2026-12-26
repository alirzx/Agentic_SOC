import json
from datetime import datetime
from uuid import uuid4

import pytest

from app.models.alert import RawAlert
from app.services.content_identity import canonical_content


def synthetic_alert(tenant=None, connector=None):
    tenant, connector = tenant or uuid4(), connector or uuid4()
    rule = "Synthetic detection"
    return RawAlert(
        tenant_id=tenant, connector_id=connector, connector_type="splunk",
        ocsf_class_uid=2004, source="Splunk", rule_id="fixture-rule", title=rule,
        description="Sanitized fixture",
        src_ip="192.0.2.1", dst_ip="198.51.100.10",
        source_event_ids=["synthetic-vendor-one"],
        event_time=datetime.fromisoformat("2026-01-01T10:00:00+00:00"),
        raw_event={
            "class_uid": 2004, "tenant_uid": str(tenant), "source_connector_id": str(connector),
            "event_id": "transport-1", "ingest_time": "first",
            "metadata": {"version": "1.1.0", "ingested_time": "first"},
            "finding": {"uid": "synthetic-vendor-one", "title": rule},
            "src_endpoint": {"ip": "192.0.2.1"}, "dst_endpoint": {"ip": "198.51.100.10"},
            "raw_data": {"source": "splunk", "external_id": "vendor-one", "payload_hash": "transport-one",
                         "entities": [{"type": "host", "value": "a.example", "role": "source"},
                                      {"type": "host", "value": "b.example", "role": "destination"}],
                         "raw_event": {"_time": "2026-01-01T10:00:00Z", "notable_id": "synthetic-vendor-one",
                                       "src": "192.0.2.1", "dest": "198.51.100.10",
                                       "evidence": {"sha256": "a" * 64, "time": "2026-01-01T09:00:00Z"}}},
        },
    )


def test_transport_differences_and_entity_reordering_keep_content_and_occurrence():
    first = synthetic_alert()
    replay = first.model_copy(deep=True)
    replay.id = uuid4()
    replay.raw_event["event_id"] = "transport-2"
    replay.raw_event["ingest_time"] = "second"
    replay.raw_event["metadata"]["ingested_time"] = "second"
    replay.raw_event["raw_data"]["payload_hash"] = "transport-two"
    replay.raw_event["raw_data"]["entities"].reverse()
    replay.raw_event["raw_data"] = json.dumps(replay.raw_event["raw_data"], sort_keys=True)
    assert canonical_content(replay) == canonical_content(first)


def test_later_source_occurrence_keeps_canonical_alert_and_distinct_occurrence():
    source = synthetic_alert()
    repeat = source.model_copy(deep=True)
    repeat.raw_event["raw_data"]["raw_event"]["notable_id"] = "next-notable"
    repeat.raw_event["raw_data"]["raw_event"]["_time"] = "2026-01-02T00:00:00Z"
    first, second = canonical_content(source), canonical_content(repeat)
    assert first.alert_id == second.alert_id
    assert first.occurrence_key != second.occurrence_key
    assert first.event_time < second.event_time


@pytest.mark.parametrize("change", ["schema", "operator", "hash", "evidence_time", "direction", "scope", "tenant", "null"])
def test_meaningful_changes_are_not_merged(change):
    source = synthetic_alert()
    second = source.model_copy(deep=True)
    raw = second.raw_event
    vendor = raw["raw_data"]["raw_event"]
    if change == "schema":
        raw["metadata"]["version"] = "1.2.0"
    elif change == "operator":
        vendor["evidence"]["operation"] = "read"
    elif change == "hash":
        vendor["evidence"]["sha256"] = "b" * 64
    elif change == "evidence_time":
        vendor["evidence"]["time"] = "2026-01-01T09:30:00Z"
    elif change == "direction":
        vendor["src"], vendor["dest"] = vendor["dest"], vendor["src"]
    elif change == "scope":
        second.connector_id = uuid4()
        raw["source_connector_id"] = str(second.connector_id)
    elif change == "tenant":
        second.tenant_id = uuid4()
        raw["tenant_uid"] = str(second.tenant_id)
    else:
        vendor["evidence"]["checksum"] = None
    assert canonical_content(source).alert_id != canonical_content(second).alert_id


def test_ambiguous_evidence_is_ineligible():
    source = synthetic_alert()
    source.raw_event["raw_data"] = {"source": "splunk", "raw_event": {"rule_name": "Same title"}}
    assert canonical_content(source) is None


@pytest.mark.asyncio
async def test_concurrent_posts_share_alert_and_one_outbox_then_preserve_next_occurrence(monkeypatch):
    import asyncio
    import os

    import asyncpg

    from app.core.config import settings
    from app.models.alert import FusedAlert, FusionDecision
    from app.services.alert_sink import AlertSink, PersistOutcome

    dsn = os.getenv("TKG_TEST_CHAIN_DSN")
    if not dsn:
        pytest.skip("requires a disposable PostgreSQL database with the SOC migration chain")
    first = synthetic_alert()
    tid, connector = first.tenant_id, first.connector_id
    monkeypatch.setattr(settings, "alert_content_dedup_mode", "enforce")
    sink = AlertSink(dsn)
    async with asyncpg.create_pool(dsn, min_size=1, max_size=6) as pool:
        sink._pool = pool
        await pool.execute("INSERT INTO tenants(id,name,slug) VALUES($1,'Synthetic content fixture',$2)", tid, str(tid))
        await pool.execute(
            "INSERT INTO connectors(id,tenant_id,name,connector_type) VALUES($1,$2,'Synthetic Splunk','splunk')",
            connector, tid,
        )
        await pool.execute(
            """INSERT INTO workspace_tkg_bindings
               (tenant_id,instance,kb_id,source_id,tkg_tenant,source_system,source_instance,connector_id,enabled,auto_ingest)
               VALUES($1,'fixture',$2,$3,$4,'splunk','qa',$5,true,true)""",
            tid, uuid4(), uuid4(), str(tid), connector,
        )

        async def submit(alert):
            identity = canonical_content(alert)
            fused = FusedAlert(id=identity.alert_id, tenant_id=tid, fusion_decision=FusionDecision.NEW_ALERT, alert=alert)
            return await sink.persist(fused, content=identity)

        try:
            # Inject a failure after the alert insert and outbox trigger.
            # The entire transaction must roll back, leaving Kafka replay safe.
            trigger = "qa_occurrence_" + tid.hex
            await pool.execute(f"""
                CREATE FUNCTION {trigger}() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN RAISE EXCEPTION 'synthetic occurrence insert failure'; END; $$;
                CREATE TRIGGER {trigger} BEFORE INSERT ON alert_occurrences
                FOR EACH ROW WHEN (NEW.tenant_id='{tid}') EXECUTE FUNCTION {trigger}();
            """)
            try:
                assert (await submit(first)).outcome is PersistOutcome.FAILED
                assert await pool.fetchval("SELECT count(*) FROM alerts WHERE tenant_id=$1", tid) == 0
                assert await pool.fetchval("SELECT count(*) FROM tkg_alert_deliveries WHERE tenant_id=$1", tid) == 0
            finally:
                await pool.execute(f"DROP TRIGGER {trigger} ON alert_occurrences; DROP FUNCTION {trigger}();")
            submissions = await asyncio.gather(*(submit(first) for _ in range(12)))
            assert sum(item.outcome is PersistOutcome.INSERTED for item in submissions) == 1
            assert len({item.alert_id for item in submissions}) == 1
            # Replaying the original input can recover an interrupted Kafka
            # publish. Distinct later occurrences remain in SQL only.
            assert all(item.triage_eligible is True for item in submissions)
            later = first.model_copy(deep=True)
            later.raw_event["raw_data"]["raw_event"].update(_time="2026-01-03T10:00:00Z", notable_id="next-notable")
            later.source_event_ids = ["next-notable"]
            assert (await submit(later)).triage_eligible is False
            assert (await submit(later)).outcome is PersistOutcome.DUPLICATE
            assert await pool.fetchval("SELECT count(*) FROM alerts WHERE tenant_id=$1", tid) == 1
            assert await pool.fetchval("SELECT count(*) FROM alert_occurrences WHERE tenant_id=$1", tid) == 2
            assert await pool.fetchval("SELECT count(*) FROM tkg_alert_deliveries WHERE tenant_id=$1", tid) == 1
            window = await pool.fetchrow("SELECT first_seen,last_seen,occurrence_count FROM alerts WHERE tenant_id=$1", tid)
            assert window["first_seen"] < window["last_seen"]
            assert window["occurrence_count"] == 2
        finally:
            async with pool.acquire() as conn, conn.transaction():
                for table in (
                    "alert_occurrences", "tkg_alert_deliveries", "alerts", "workspace_tkg_bindings",
                    "connectors", "workspace_tkg_connector_owners", "workspace_tkg_kbs",
                ):
                    await conn.execute(f"DELETE FROM {table} WHERE tenant_id=$1", tid)
                await conn.execute("DELETE FROM tenants WHERE id=$1", tid)


@pytest.mark.asyncio
async def test_reviewed_pre104_row_keeps_its_id_and_suppresses_duplicate_work(monkeypatch):
    import asyncio
    import os

    import asyncpg

    from app.core.config import settings
    from app.models.alert import FusedAlert, FusionDecision
    from app.services.alert_sink import AlertSink
    from app.services.legacy_content import review
    from app.services.promoter import promote_normalized_event

    dsn = os.getenv("TKG_TEST_CHAIN_DSN")
    if not dsn:
        pytest.skip("requires migrated disposable database")
    source = synthetic_alert()
    tid, cid = source.tenant_id, source.connector_id
    raw = source.raw_event
    raw["finding"].update(rule_id="fixture", desc="Synthetic observation")
    raw["metadata"]["product"] = {"name": "Splunk"}
    alert = promote_normalized_event({"connector_type": "splunk", "ocsf_event": raw})
    identity = canonical_content(alert)
    old_id = uuid4()
    sink = AlertSink(dsn)
    async with asyncpg.create_pool(dsn, min_size=1, max_size=3) as pool:
        sink._pool = pool
        await pool.execute("INSERT INTO tenants(id,name,slug) VALUES($1,'Legacy fixture',$2)", tid, str(tid))
        await pool.execute("INSERT INTO connectors(id,tenant_id,name,connector_type) VALUES($1,$2,'Fixture','splunk')", cid, tid)
        monkeypatch.setattr(settings, "alert_content_dedup_mode", "off")
        fused = FusedAlert(id=old_id, tenant_id=tid, fusion_decision=FusionDecision.NEW_ALERT, alert=alert)
        assert (await sink.persist(fused)).persisted
        async with pool.acquire() as conn:
            assert await review(conn, tid, uuid4(), old_id) is None
            assert await review(conn, tid, cid, old_id) == identity
            assert await conn.fetchval("SELECT canonical_content_version FROM alerts WHERE id=$1", old_id) is None
            with pytest.raises(ValueError):
                await review(conn, tid, cid, old_id, "stale")
            await review(conn, tid, cid, old_id, identity.digest)
        monkeypatch.setattr(settings, "alert_content_dedup_mode", "enforce")
        fused.id = identity.alert_id
        replay = await sink.persist(fused, content=identity)
        assert replay.alert_id == str(old_id) and replay.triage_eligible is False
        alert.raw_event["raw_data"]["raw_event"]["notable_id"] = "later"
        later = canonical_content(alert)
        assert later.digest == identity.digest and later.occurrence_key != identity.occurrence_key
        results = await asyncio.gather(*(sink.persist(fused, content=later) for _ in range(5)))
        assert all(r.alert_id == str(old_id) and r.triage_eligible is False for r in results)
        assert await pool.fetchval("SELECT count(*) FROM alerts WHERE tenant_id=$1", tid) == 1
        assert await pool.fetchval("SELECT occurrence_count FROM alerts WHERE id=$1", old_id) == 2
