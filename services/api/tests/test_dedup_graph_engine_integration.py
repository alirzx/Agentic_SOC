"""
Integration tests for deduplication and graph engine alert discovery.

Tests verify that:
1. Deduplication keeps loser alert rows as hidden occurrences
2. Losers never remain in Case ownership or Case cache
3. Losers never remain in correlation observations or Neo4j evidence
4. Graph engine creates cases only from canonical available alerts
5. Alert counts remain consistent across live endpoints

Requires: AISOC_RUN_INTEGRATION=1 pytest -m integration
    to run against a live, migrated PostgreSQL database.
"""

from __future__ import annotations

import os
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not os.getenv("AISOC_RUN_INTEGRATION"),
        reason="set AISOC_RUN_INTEGRATION=1 to run graph engine integration tests against Postgres",
    ),
]


# ════════════════════════════════════════════════════════════════════════════════
# FIXTURES
# ════════════════════════════════════════════════════════════════════════════════


@pytest.fixture(scope="function")
async def integration_db():
    """Create test database session with isolated tenant."""
    from app.db.database import AsyncSessionLocal, Base, engine
    from app.models.tenant import Tenant

    # Create all tables if they don't exist
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    # Create session with a dedicated test tenant
    async with AsyncSessionLocal() as session:
        tenant_id = uuid4()
        session.add(
            Tenant(
                id=tenant_id,
                name="Graph Engine Test Tenant",
                slug=f"graph-test-{uuid4().hex[:8]}",
                mssp_role="standalone",
            )
        )
        await session.commit()
        session.tenant_id = tenant_id

        yield session

    # Cleanup
    try:
        async with AsyncSessionLocal() as session:
            # Clear observations, cases, and alerts for this tenant
            for table in ("correlation_observations", "aisoc_cases", "alerts"):
                await session.execute(
                    text(f"DELETE FROM {table} WHERE tenant_id = :tid"),
                    {"tid": str(tenant_id)},
                )
            await session.execute(
                text("DELETE FROM tenants WHERE id = :tid"), {"tid": str(tenant_id)}
            )
            await session.commit()
    except Exception:
        pass  # Ignore cleanup errors


@pytest.mark.asyncio
async def test_graph_engine_alert_coverage(integration_db: AsyncSession):
    """
    Verify graph engine has access to most alerts (99%+ coverage).
    Ensures deduplication didn't hide alerts from correlation engine.
    """
    tenant_id = integration_db.tenant_id
    async with integration_db.begin():
        # Count total alerts
        total_result = await integration_db.execute(text('''
            SELECT COUNT(*) as total
            FROM alerts
            WHERE tenant_id = :tid
        ''').bindparams(tid=tenant_id))
        total_alerts = total_result.scalar()
        
        if total_alerts == 0:
            pytest.skip("No alerts in database")
        
        # Count alerts in correlation_observations
        obs_result = await integration_db.execute(text('''
            SELECT COUNT(DISTINCT alert_id) as unique_alerts
            FROM (
                SELECT DISTINCT unnest(alert_ids) as alert_id
                FROM correlation_observations
                WHERE tenant_id = :tid
            ) t
        ''').bindparams(tid=tenant_id))
        
        obs_alert_count = obs_result.scalar() or 0
        
        # Verify coverage >= 99%
        coverage = (obs_alert_count / total_alerts) * 100 if total_alerts > 0 else 0
        
        assert coverage >= 99.0, (
            f"Graph engine alert coverage too low: {obs_alert_count}/{total_alerts} "
            f"({coverage:.1f}%). Expected >= 99%"
        )


@pytest.mark.asyncio
async def test_deduplicated_losers_are_witnesses_not_case_members(integration_db: AsyncSession):
    """Losers stay in the observation ledger as witnesses; they are never Case members."""
    tenant_id = integration_db.tenant_id
    async with integration_db.begin():
        total_dedup_result = await integration_db.execute(text('''
            SELECT COUNT(*) as total_dedup
            FROM alerts
            WHERE funnel_stage = 'deduplicated'
            AND tenant_id = :tid
        ''').bindparams(tid=tenant_id))

        total_dedup = total_dedup_result.scalar() or 0

        if total_dedup == 0:
            pytest.skip("No deduplicated alerts in database")

        cased_loser_result = await integration_db.execute(text('''
            SELECT COUNT(*) as cnt
            FROM alerts
            WHERE funnel_stage = 'deduplicated'
              AND case_id IS NOT NULL
              AND tenant_id = :tid
        ''').bindparams(tid=tenant_id))
        assert (cased_loser_result.scalar() or 0) == 0, (
            "deduplicated loser rows must never carry case_id"
        )

        orphan_winners_result = await integration_db.execute(text('''
            SELECT COUNT(*) as cnt
            FROM alerts a
            JOIN alerts w ON w.tenant_id = a.tenant_id AND w.id = a.canonical_alert_id
            WHERE a.tenant_id = :tid
              AND a.funnel_stage = 'deduplicated'
              AND w.case_id IS NOT NULL
              AND NOT EXISTS (
                  SELECT 1 FROM case_dedup_witnesses cw
                   WHERE cw.tenant_id = a.tenant_id
                     AND cw.case_id = w.case_id
                     AND cw.alert_id = a.id
              )
        ''').bindparams(tid=tenant_id))
        assert (orphan_winners_result.scalar() or 0) == 0, (
            "every cased winner's deduplicated loser must be linked in case_dedup_witnesses"
        )


@pytest.mark.asyncio
async def test_case_membership_preserved_after_dedup(integration_db: AsyncSession):
    """
    Verify that alerts with case_id maintain their case membership after deduplication.
    Tests the two-path logic in exact_dedupe.py.
    """
    tenant_id = integration_db.tenant_id
    async with integration_db.begin():
        # Get a case with alerts
        case_result = await integration_db.execute(text('''
            SELECT id, alert_ids
            FROM aisoc_cases
            WHERE creation_method = 'graph_correlation'
            AND tenant_id = :tid
            AND array_length(alert_ids, 1) > 0
            LIMIT 1
        ''').bindparams(tid=tenant_id))
        
        case_row = case_result.fetchone()
        if not case_row:
            pytest.skip("No graph_correlation cases in database")
        
        case_id = case_row[0]
        alert_ids_in_case = case_row[1] or []
        case_alert_count = len(alert_ids_in_case)
        
        # Verify all alerts in case exist in DB
        existing_result = await integration_db.execute(text(f'''
            SELECT COUNT(*) as cnt
            FROM alerts
            WHERE id = ANY(ARRAY{alert_ids_in_case!r}::uuid[])
            AND tenant_id = :tid
        ''').bindparams(tid=tenant_id))
        
        existing_count = existing_result.scalar() or 0
        
        assert existing_count == case_alert_count, (
            f"Case {case_id} has {case_alert_count} alert_ids but only "
            f"{existing_count} exist in alerts table"
        )
        
        # Verify no deduplicated loser is in this case cache or ownership.
        invalid_result = await integration_db.execute(text(f'''
            SELECT COUNT(*) as cnt
            FROM alerts
            WHERE id = ANY(ARRAY{alert_ids_in_case!r}::uuid[])
            AND tenant_id = :tid
            AND case_id IS NOT NULL
            AND case_id != :case_id
        ''').bindparams(tid=tenant_id, case_id=case_id))
        
        invalid_count = invalid_result.scalar() or 0
        
        assert invalid_count == 0, (
            f"Case {case_id} has {invalid_count} alerts pointing to different cases"
        )

        loser_count = await integration_db.execute(text(f'''
            SELECT COUNT(*)
            FROM alerts
            WHERE id = ANY(ARRAY{alert_ids_in_case!r}::uuid[])
            AND tenant_id = :tid
            AND (
                funnel_stage = 'deduplicated'
                OR canonical_alert_id IS NOT NULL
            )
        ''').bindparams(tid=tenant_id))
        assert loser_count.scalar() == 0, (
            f"Case {case_id} contains deduplicated loser rows in its cache"
        )


@pytest.mark.asyncio
async def test_alert_counts_consistency_across_endpoints(integration_db: AsyncSession):
    """
    Verify alert counts are consistent between:
    - aisoc_cases.alert_ids (list endpoint)
    - correlation_observations (modal endpoint)
    """
    tenant_id = integration_db.tenant_id
    async with integration_db.begin():
        # Get a case
        case_result = await integration_db.execute(text('''
            SELECT id, alert_ids
            FROM aisoc_cases
            WHERE creation_method = 'graph_correlation'
            AND tenant_id = :tid
            AND array_length(alert_ids, 1) > 0
            ORDER BY array_length(alert_ids, 1) DESC
            LIMIT 1
        ''').bindparams(tid=tenant_id))
        
        case_row = case_result.fetchone()
        if not case_row:
            pytest.skip("No graph_correlation cases in database")
        
        case_id = case_row[0]
        alert_ids_from_case = set(str(aid) for aid in (case_row[1] or []))
        case_alert_count = len(alert_ids_from_case)
        
        # Count unique alerts in observations that overlap with case alerts
        obs_result = await integration_db.execute(text(f'''
            SELECT COUNT(DISTINCT alert_id) as unique_alerts
            FROM (
                SELECT DISTINCT unnest(alert_ids) as alert_id
                FROM correlation_observations
                WHERE tenant_id = :tid
                AND alert_ids && ARRAY{case_row[1]!r}::uuid[]
            ) t
        ''').bindparams(tid=tenant_id))
        
        obs_alert_count = obs_result.scalar() or 0
        
        # Both should be very close (allowing for slight edge cases)
        # At minimum, all case alerts should be found in observations
        assert obs_alert_count >= case_alert_count * 0.95, (
            f"Case {case_id}: Found only {obs_alert_count} alerts in observations "
            f"but case has {case_alert_count} alerts. Coverage: "
            f"{(obs_alert_count/case_alert_count)*100:.1f}%"
        )


@pytest.mark.asyncio
async def test_loser_observations_are_linked_as_witnesses_or_uncased(integration_db: AsyncSession):
    """A loser in the ledger is either uncased or a witness of a Case that owns its winner."""
    tenant_id = integration_db.tenant_id
    async with integration_db.begin():
        orphan_result = await integration_db.execute(text('''
            SELECT COUNT(DISTINCT co.observation_key) as obs_count
            FROM correlation_observations co
            JOIN alerts a
              ON a.tenant_id = co.tenant_id
             AND a.id = ANY(co.alert_ids)
            JOIN alerts w
              ON w.tenant_id = a.tenant_id
             AND w.id = a.canonical_alert_id
            WHERE co.tenant_id = :tid
              AND (a.funnel_stage = 'deduplicated' OR a.canonical_alert_id IS NOT NULL)
              AND w.case_id IS NOT NULL
              AND a.case_id IS NOT NULL
        ''').bindparams(tid=tenant_id))

        assert (orphan_result.scalar() or 0) == 0, (
            "a dedup loser must never be a Case member, even when its winner is cased"
        )


@pytest.mark.asyncio
async def test_dedup_status_breakdown(integration_db: AsyncSession):
    """
    Verify deduplication status breakdown makes sense.
    Should have mix of cased, deduplicated, and other stages.
    """
    tenant_id = integration_db.tenant_id
    async with integration_db.begin():
        status_result = await integration_db.execute(text('''
            SELECT funnel_stage, COUNT(*) as cnt
            FROM alerts
            WHERE tenant_id = :tid
            GROUP BY funnel_stage
            ORDER BY cnt DESC
        ''').bindparams(tid=tenant_id))
        
        status_counts = {}
        total = 0
        for row in status_result:
            status_counts[row[0]] = row[1]
            total += row[1]
        
        if total == 0:
            pytest.skip("No alerts in database")
        
        # Verify we have at least some deduplicated alerts
        dedup_count = status_counts.get('deduplicated', 0)
        dedup_pct = (dedup_count / total) * 100 if total > 0 else 0
        
        # This is informational; dedup % can vary based on data
        # Just verify deduplicated alerts exist if there's enough data
        if total > 100:
            assert dedup_count > 0, "Expected some deduplicated alerts in larger dataset"
