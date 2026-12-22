"""Selection rules for the auto-triage DLQ replay tool."""

from __future__ import annotations

import sys
from pathlib import Path

_AGENTS_ROOT = Path(__file__).resolve().parents[1]
if str(_AGENTS_ROOT) not in sys.path:
    sys.path.insert(0, str(_AGENTS_ROOT))

from app.scripts.replay_triage_dlq import select_records  # noqa: E402

TENANT_A = "f89d901e-df78-491f-84f2-457967799ad9"
TENANT_B = "5b47e6ac-2191-48cd-b5bc-3dba214d70f3"


def _record(alert_id: str, tenant: str, *, error: str = "PrivacyConfigurationError", at: str = "2026-12-21T06:57:00+00:00") -> dict:
    return {
        "alert_id": alert_id,
        "error": error,
        "dead_lettered_at": at,
        "original": {"alert_row_id": alert_id, "alert": {"id": alert_id, "tenant_id": tenant}},
    }


def test_filters_by_tenant_error_and_since() -> None:
    records = [
        _record("a1", TENANT_A),
        _record("a2", TENANT_B),
        _record("a3", TENANT_A, error="LedgerPersistError"),
        _record("a4", TENANT_A, at="2026-12-20T23:59:00+00:00"),
    ]

    picked = select_records(
        records, tenants={TENANT_A}, since="2026-12-21", errors={"PrivacyConfigurationError"}
    )

    assert list(picked) == ["a1"]
    assert picked["a1"]["alert"]["tenant_id"] == TENANT_A


def test_dedupes_alert_ids_and_skips_undecodable_originals() -> None:
    records = [
        _record("a1", TENANT_A),
        _record("a1", TENANT_A),
        {"alert_id": "", "error": "invalid_envelope", "original": {"raw": "garbage"}},
    ]

    picked = select_records(records, tenants=set(), since="", errors=set())

    assert list(picked) == ["a1"]
