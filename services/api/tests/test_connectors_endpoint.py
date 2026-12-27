"""Unit tests for the connectors API proxy helpers.

Full end-to-end CRUD tests would need a Postgres fixture and the auth
stack wired up, which the rest of this test suite generally skips. The
parts that *are* worth covering in isolation are the inter-service
proxy helpers — they hold the catalog validation and error mapping
logic that the wizard depends on, and they fail in subtle ways when the
connectors microservice misbehaves.

We mock ``httpx.AsyncClient`` directly because:

* It's the seam between this service and the connectors microservice;
  pinning it in tests is enough to characterise our behaviour without
  pulling up a second FastAPI app.
* The error-mapping logic (503 / 502 / 422 passthrough) only has
  meaningful assertions when we can synthesise specific upstream
  status codes.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from app.api.v1.endpoints.connectors import (
    _delete_connector_dependencies,
    _fallback_splunk_query_default,
    _fetch_catalog,
    _kick_initial_poll,
    _load_fallback_catalog,
    _merge_connector_config_update,
    _proxy_test_connection,
    _splunk_rule_context_response,
    _validate_connector_type,
)
from fastapi import HTTPException


def _mock_response(status_code: int, json_body: Any) -> MagicMock:
    """Build a MagicMock that quacks like an httpx.Response."""
    resp = MagicMock(spec=httpx.Response)
    resp.status_code = status_code
    resp.json = MagicMock(return_value=json_body)
    if status_code >= 400:
        resp.raise_for_status = MagicMock(side_effect=httpx.HTTPStatusError(f"upstream {status_code}", request=MagicMock(), response=resp))
    else:
        resp.raise_for_status = MagicMock()
    return resp


def _patched_client(get_resp: MagicMock | None = None, post_resp: MagicMock | None = None):
    """Patch httpx.AsyncClient with a context-managed mock client."""
    client_instance = MagicMock()
    client_instance.get = AsyncMock(return_value=get_resp) if get_resp else AsyncMock()
    client_instance.post = AsyncMock(return_value=post_resp) if post_resp else AsyncMock()
    client_cm = MagicMock()
    client_cm.__aenter__ = AsyncMock(return_value=client_instance)
    client_cm.__aexit__ = AsyncMock(return_value=None)
    return patch(
        "app.api.v1.endpoints.connectors.httpx.AsyncClient",
        return_value=client_cm,
    )


# ---------------------------------------------------------------- catalog


@pytest.mark.asyncio
async def test_delete_connector_dependencies_is_tenant_scoped() -> None:
    import uuid

    db = MagicMock()
    db.execute = AsyncMock()
    tenant_id = uuid.uuid4()
    connector_id = uuid.uuid4()

    await _delete_connector_dependencies(db, tenant_id, connector_id)

    assert db.execute.await_count == 2
    assert {str(call.args[0]).split()[2] for call in db.execute.await_args_list} == {
        "oauth_states", "splunk_rule_context",
    }
    for call in db.execute.await_args_list:
        params = call.args[1]
        assert params == {"tenant_id": tenant_id, "connector_id": connector_id}


@pytest.mark.asyncio
async def test_fetch_catalog_returns_schemas() -> None:
    fake_schemas = [
        {"connector_id": "splunk", "name": "Splunk", "category": "siem", "fields": []},
    ]
    resp = _mock_response(200, {"schemas": fake_schemas})
    with _patched_client(get_resp=resp):
        result = await _fetch_catalog()
    assert result == fake_schemas


@pytest.mark.asyncio
async def test_fetch_catalog_falls_back_when_service_unreachable() -> None:
    """If the connectors microservice is down, the API serves the bundled
    catalog from the image. Single-tenant / demo deploys frequently run
    without a dedicated connectors service, so a transient network blip
    must not blow up listing the catalog. We only raise 503 if the
    bundled fallback is *also* empty (handled by the next test)."""
    client_instance = MagicMock()
    client_instance.get = AsyncMock(side_effect=httpx.ConnectError("connection refused"))
    client_cm = MagicMock()
    client_cm.__aenter__ = AsyncMock(return_value=client_instance)
    client_cm.__aexit__ = AsyncMock(return_value=None)
    with patch(
        "app.api.v1.endpoints.connectors.httpx.AsyncClient",
        return_value=client_cm,
    ):
        result = await _fetch_catalog()
    # The bundled catalog ships with at least one connector schema; we
    # don't pin a specific count because that's churned by the marketplace
    # sync. The contract is "non-empty list of schemas" — that's enough
    # for the API surface to keep serving.
    assert isinstance(result, list)
    assert result, "expected bundled fallback catalog to be non-empty"


@pytest.mark.asyncio
async def test_fetch_catalog_raises_503_when_unreachable_and_no_fallback() -> None:
    """If the service is down AND the bundled fallback is empty, surface
    503 rather than returning an empty catalog (which would silently
    break the connectors UI). We patch the fallback loader to simulate a
    deploy that shipped without bundled schemas."""
    client_instance = MagicMock()
    client_instance.get = AsyncMock(side_effect=httpx.ConnectError("connection refused"))
    client_cm = MagicMock()
    client_cm.__aenter__ = AsyncMock(return_value=client_instance)
    client_cm.__aexit__ = AsyncMock(return_value=None)
    with (
        patch(
            "app.api.v1.endpoints.connectors.httpx.AsyncClient",
            return_value=client_cm,
        ),
        patch(
            "app.api.v1.endpoints.connectors._load_fallback_catalog",
            return_value=[],
        ),
    ):
        with pytest.raises(HTTPException) as exc_info:
            await _fetch_catalog()
    assert exc_info.value.status_code == 503


def test_fallback_catalog_splunk_matches_connector_schema() -> None:
    """Bundled fallback must expose the same Splunk fields/defaults as the
    connectors service so the Add/Edit form does not change when that service
    is stopped."""
    catalog = _load_fallback_catalog()
    splunk = next(e for e in catalog if e.get("connector_id") == "splunk")
    fields = {f.get("name"): f for f in splunk.get("fields", [])}
    for name in (
        "query_mode",
        "pipeline_max_notables",
        "fallback_to_simple_on_failure",
        "enable_rule_enrichment",
    ):
        assert name in fields, name
    assert fields["query_mode"]["default"] == "pipeline"
    legacy_stub = (
        "search index=notable | table _time source search_name severity urgency host "
        "dvc dest dest_port transport src src_ip source_guid source_event_id event_id _cd _raw"
    )
    full_default = fields["custom_search"]["default"]
    assert full_default != legacy_stub
    assert "| eval llm_payload=json_object" in full_default
    assert _fallback_splunk_query_default("simple") == "search index=notable | table _time _raw"
    assert _fallback_splunk_query_default("pipeline") == full_default
    assert _fallback_splunk_query_default("auto") == full_default
    assert _fallback_splunk_query_default("full") == full_default
    assert _fallback_splunk_query_default("full") != legacy_stub


def test_fallback_splunk_query_default_rejects_legacy_table_stub() -> None:
    """A stale fallback catalog must not silently serve the legacy table query."""
    stale = [
        {
            "connector_id": "splunk",
            "fields": [
                {
                    "name": "custom_search",
                    "default": (
                        "search index=notable | table _time source search_name severity urgency host "
                        "dvc dest dest_port transport src src_ip source_guid source_event_id event_id _cd _raw"
                    ),
                }
            ],
        }
    ]
    with patch(
        "app.api.v1.endpoints.connectors._load_fallback_catalog",
        return_value=stale,
    ):
        assert _fallback_splunk_query_default("pipeline") is None
        assert _fallback_splunk_query_default("auto") is None
        assert _fallback_splunk_query_default("full") is None
        assert _fallback_splunk_query_default("simple") == "search index=notable | table _time _raw"


@pytest.mark.asyncio
async def test_fetch_catalog_raises_502_for_malformed_body() -> None:
    """A 200 with the wrong shape is the connectors service's fault."""
    resp = _mock_response(200, {"schemas": "not-a-list"})
    with _patched_client(get_resp=resp):
        with pytest.raises(HTTPException) as exc_info:
            await _fetch_catalog()
    assert exc_info.value.status_code == 502


# ------------------------------------------------ connector config updates


def test_splunk_rule_context_response_normalizes_macro_jsonb() -> None:
    from datetime import UTC, datetime

    now = datetime.now(UTC)

    response = _splunk_rule_context_response({
        "rule_key": "disabled rule",
        "rule_name": "Disabled Rule",
        "spl": "search index=notable",
        "title_template": None,
        "description_template": None,
        "description": "Disabled rule",
        "is_enabled": False,
        "cron_schedule": "0 * * * *",
        "dispatch_earliest": "-1h",
        "dispatch_latest": "now",
        "macro_definitions": '[{"name":"approved_filter","definition":"search *"}]',
        "refreshed_at": now,
        "updated_at": now,
    })

    assert response.is_enabled is False
    assert response.macro_definitions[0]["name"] == "approved_filter"
    assert response.dispatch_earliest == "-1h"


def test_query_config_change_clears_stale_checkpoint() -> None:
    existing = {
        "query_mode": "simple",
        "custom_search": "search index=notable search_name=RuleA | head 1 | table _time _raw",
        "page_size": 500,
        "checkpoint": {
            "time": "2026-12-06T21:10:56+03:30",
            "id": "event-1",
            "seen": ["event-1"],
        },
    }

    merged = _merge_connector_config_update(
        existing,
        {"custom_search": "search index=notable search_name=RuleA | head 10 | table _time _raw"},
    )

    assert "checkpoint" not in merged
    assert merged["resume_from_earliest"] is True
    assert merged["page_size"] == 500
    assert merged["custom_search"].endswith("head 10 | table _time _raw")


@pytest.mark.parametrize(
    ("incoming", "expected_checkpoint"),
    [
        ({"page_size": 1000}, True),
        ({"query_mode": "simple"}, True),
        ({"query_mode": "auto"}, False),
        ({"saved_search": "New Search"}, False),
        ({"earliest_time": "-30d@d"}, False),
    ],
)
def test_unrelated_config_edits_preserve_checkpoint(incoming, expected_checkpoint) -> None:
    checkpoint = {"time": "2026-12-06T21:10:56+03:30", "id": "event-1"}
    existing = {
        "query_mode": "simple",
        "saved_search": "",
        "earliest_time": "-90d@d",
        "checkpoint": checkpoint,
    }

    merged = _merge_connector_config_update(existing, incoming)

    assert (merged.get("checkpoint") is checkpoint) is expected_checkpoint
    if expected_checkpoint:
        assert "resume_from_earliest" not in merged
    else:
        assert merged.get("resume_from_earliest") is True


# -------------------------------------------------------- type validation


@pytest.mark.asyncio
async def test_validate_connector_type_accepts_known() -> None:
    fake_schemas = [{"connector_id": "splunk", "category": "siem", "name": "Splunk"}]
    resp = _mock_response(200, {"schemas": fake_schemas})
    with _patched_client(get_resp=resp):
        entry = await _validate_connector_type("splunk")
    assert entry["connector_id"] == "splunk"
    assert entry["category"] == "siem"


@pytest.mark.asyncio
async def test_validate_connector_type_rejects_unknown() -> None:
    """Unknown connector_type → 422 with the list of known ids."""
    fake_schemas = [{"connector_id": "splunk", "category": "siem"}]
    resp = _mock_response(200, {"schemas": fake_schemas})
    with _patched_client(get_resp=resp):
        with pytest.raises(HTTPException) as exc_info:
            await _validate_connector_type("not_a_real_connector")
    assert exc_info.value.status_code == 422
    assert "splunk" in exc_info.value.detail


# ------------------------------------------------------------ test proxy


@pytest.mark.asyncio
async def test_proxy_test_connection_passthrough_success() -> None:
    """A 200 from upstream is returned as-is."""
    upstream_body = {"success": True, "connector": "splunk", "version": "9.0"}
    resp = _mock_response(200, upstream_body)
    with _patched_client(post_resp=resp):
        result = await _proxy_test_connection("splunk", {"token": "x"}, {"host": "y"})
    assert result == upstream_body


@pytest.mark.asyncio
async def test_proxy_test_connection_passthrough_connector_failure() -> None:
    """A 200 with success=False is *also* a normal return — connector said no."""
    upstream_body = {"success": False, "connector": "splunk", "error": "401 Unauthorized"}
    resp = _mock_response(200, upstream_body)
    with _patched_client(post_resp=resp):
        result = await _proxy_test_connection("splunk", {"token": "bad"}, {})
    # Critically, this is NOT raised — the wizard wants to render the
    # connector's own error message.
    assert result["success"] is False
    assert result["error"] == "401 Unauthorized"


@pytest.mark.asyncio
async def test_proxy_test_connection_422_passes_detail() -> None:
    """422 from upstream means schema mismatch; surface the detail."""
    resp = _mock_response(422, {"detail": "missing field 'tenant_id'"})
    with _patched_client(post_resp=resp):
        with pytest.raises(HTTPException) as exc_info:
            await _proxy_test_connection("azure_entra", {}, {})
    assert exc_info.value.status_code == 422
    assert "tenant_id" in exc_info.value.detail


@pytest.mark.asyncio
async def test_proxy_test_connection_404_becomes_503() -> None:
    """A 404 mid-request means the connector class vanished — transient.

    We treat it as 503 (try again) rather than 404 (the user did something
    wrong) because the catalog check happens *before* this proxy call,
    so by the time we get a 404 the catalog and the runtime have drifted.
    """
    resp = _mock_response(404, {"detail": "not found"})
    with _patched_client(post_resp=resp):
        with pytest.raises(HTTPException) as exc_info:
            await _proxy_test_connection("splunk", {}, {})
    assert exc_info.value.status_code == 503


@pytest.mark.asyncio
async def test_proxy_test_connection_5xx_becomes_502() -> None:
    """Upstream 500s are bad-gateway from our perspective."""
    resp = _mock_response(500, {"detail": "boom"})
    with _patched_client(post_resp=resp):
        with pytest.raises(HTTPException) as exc_info:
            await _proxy_test_connection("splunk", {}, {})
    assert exc_info.value.status_code == 502


@pytest.mark.asyncio
async def test_proxy_test_connection_unreachable_becomes_503() -> None:
    """Network errors are 503 — connectors service is down."""
    client_instance = MagicMock()
    client_instance.post = AsyncMock(side_effect=httpx.ConnectError("conn refused"))
    client_cm = MagicMock()
    client_cm.__aenter__ = AsyncMock(return_value=client_instance)
    client_cm.__aexit__ = AsyncMock(return_value=None)
    with patch(
        "app.api.v1.endpoints.connectors.httpx.AsyncClient",
        return_value=client_cm,
    ):
        with pytest.raises(HTTPException) as exc_info:
            await _proxy_test_connection("splunk", {}, {})
    assert exc_info.value.status_code == 503


@pytest.mark.asyncio
async def test_proxy_test_connection_non_dict_body_normalised() -> None:
    """Defend against connectors microservice returning a non-dict 200."""
    resp = _mock_response(200, "ok")
    with _patched_client(post_resp=resp):
        result = await _proxy_test_connection("splunk", {}, {})
    assert isinstance(result, dict)
    assert result["success"] is False


def test_build_connector_response_tolerates_null_jsonb() -> None:
    """Hand-updated / partially-migrated rows must not 500 GET /connectors."""
    from datetime import UTC, datetime
    from uuid import uuid4

    from app.api.v1.endpoints.connectors import _build_connector_response

    row = MagicMock()
    row.id = uuid4()
    row.tenant_id = uuid4()
    row.name = "Splunk"
    row.connector_type = "splunk"
    row.category = "siem"
    row.is_enabled = True
    row.connector_config = None
    row.auth_config = None
    row.health_status = "healthy"
    row.last_health_check = None
    row.last_sync = None
    row.events_ingested = 3
    row.events_dropped = None
    row.error_count = None
    row.schema_fingerprint = None
    row.last_schema_drift_at = None
    row.last_drift_details = "not-a-dict"
    row.last_event_at = None
    row.last_event_kind = None
    row.oauth_provisioned = None
    row.allowed_capabilities = {"pull": True}
    row.tags = None
    row.created_at = datetime.now(UTC)
    row.updated_at = None

    actual = _build_connector_response(row)
    assert actual.connector_config == {}
    assert actual.tags == []
    assert actual.events_dropped == 0
    assert actual.last_drift_details is None
    assert actual.allowed_capabilities == []
    assert actual.freshness is not None
    assert actual.freshness.status == "unknown"


def test_build_connector_response_recovers_corrupt_config_array() -> None:
    """Array-shaped connector_config (checkpoint bug) must not 500 the list."""
    from datetime import UTC, datetime
    from uuid import uuid4

    from app.api.v1.endpoints.connectors import _build_connector_response

    row = MagicMock()
    row.id = uuid4()
    row.tenant_id = uuid4()
    row.name = "Splunk"
    row.connector_type = "splunk"
    row.category = "siem"
    row.is_enabled = True
    row.connector_config = [
        {"poll_interval_seconds": 1800, "ssl_verify": False},
        '{"checkpoint": {"time": "2026-07-01T12:48:35Z", "id": "abc"}}',
    ]
    row.health_status = "healthy"
    row.last_health_check = None
    row.last_sync = None
    row.events_ingested = 3
    row.events_dropped = 0
    row.error_count = 0
    row.schema_fingerprint = None
    row.last_schema_drift_at = None
    row.last_drift_details = None
    row.last_event_at = None
    row.last_event_kind = None
    row.oauth_provisioned = False
    row.allowed_capabilities = None
    row.tags = []
    row.created_at = datetime.now(UTC)
    row.updated_at = datetime.now(UTC)

    actual = _build_connector_response(row)
    assert actual.connector_config["poll_interval_seconds"] == 1800
    assert actual.connector_config["checkpoint"]["id"] == "abc"
    assert actual.freshness is not None
    assert actual.freshness.expected_cadence_seconds == 1800

    from datetime import UTC, datetime, timedelta
    from uuid import uuid4

    from app.api.v1.endpoints.connectors import _build_connector_response

    row = MagicMock()
    row.id = uuid4()
    row.tenant_id = uuid4()
    row.name = "Splunk"
    row.connector_type = "splunk"
    row.category = "siem"
    row.is_enabled = True
    row.connector_config = {"poll_interval_seconds": 1800}
    row.health_status = "healthy"
    row.last_health_check = None
    row.last_sync = None
    row.events_ingested = 3
    row.events_dropped = 0
    row.error_count = 0
    row.schema_fingerprint = None
    row.last_schema_drift_at = None
    row.last_drift_details = None
    row.last_event_at = datetime.now(UTC) - timedelta(minutes=20)
    row.last_event_kind = "alert"
    row.oauth_provisioned = False
    row.allowed_capabilities = None
    row.tags = ["prod"]
    row.created_at = datetime.now(UTC)
    row.updated_at = datetime.now(UTC)

    actual = _build_connector_response(row)
    assert actual.freshness is not None
    assert actual.freshness.expected_cadence_seconds == 1800
    assert actual.freshness.status == "green"


def test_public_auth_fields_returns_splunk_url_and_username_not_secrets() -> None:
    from datetime import UTC, datetime
    from uuid import uuid4

    from app.api.v1.endpoints.connectors import _build_connector_response

    row = MagicMock()
    row.id = uuid4()
    row.tenant_id = uuid4()
    row.name = "Splunk SIEM CAO"
    row.connector_type = "splunk"
    row.category = "siem"
    row.is_enabled = True
    row.connector_config = {"custom_search": "search index=agentic*"}
    row.auth_config = {
        "base_url": "vault:v1:url",
        "username": "vault:v1:user",
        "password": "vault:v1:pass",
        "token": "vault:v1:token",
    }
    row.health_status = "healthy"
    row.last_health_check = None
    row.last_sync = None
    row.events_ingested = 1
    row.events_dropped = 0
    row.error_count = 0
    row.schema_fingerprint = None
    row.last_schema_drift_at = None
    row.last_drift_details = None
    row.last_event_at = None
    row.last_event_kind = None
    row.oauth_provisioned = False
    row.allowed_capabilities = None
    row.tags = []
    row.created_at = datetime.now(UTC)
    row.updated_at = datetime.now(UTC)

    vault = MagicMock()
    vault.decrypt_dict.return_value = {
        "base_url": "https://192.168.0.10:8089",
        "username": "admin",
        "password": "super-secret",
        "token": "tok-secret",
    }
    with patch("app.api.v1.endpoints.connectors.get_vault", return_value=vault):
        actual = _build_connector_response(row)

    assert actual.auth_public == {
        "base_url": "https://192.168.0.10:8089",
        "username": "admin",
    }
    assert "password" not in actual.auth_public
    assert "token" not in actual.auth_public
    dumped = actual.model_dump()
    assert "super-secret" not in str(dumped)
    assert "tok-secret" not in str(dumped)


def test_overlay_auth_config_keeps_blank_secrets() -> None:
    from app.api.v1.endpoints.connectors import _overlay_auth_config

    merged = _overlay_auth_config(
        {
            "base_url": "https://old.example:8089",
            "username": "admin",
            "password": "saved-password",
        },
        {"base_url": "https://192.168.0.10:8089", "password": "", "username": "admin"},
    )
    assert merged["base_url"] == "https://192.168.0.10:8089"
    assert merged["password"] == "saved-password"


# ------------------------------------------------- initial poll on create


@pytest.mark.asyncio
async def test_kick_initial_poll_asks_scheduler_to_poll_new_connector() -> None:
    """A new connector must start its first poll without waiting for the tick."""
    from uuid import uuid4

    connector_id = uuid4()
    with _patched_client(post_resp=_mock_response(200, {"ok": True})) as patched:
        await _kick_initial_poll(connector_id)

    client_instance = patched.return_value.__aenter__.return_value
    client_instance.post.assert_awaited_once()
    url = client_instance.post.await_args.args[0]
    assert url.endswith(f"/api/v1/scheduler/poll/{connector_id}")


@pytest.mark.asyncio
async def test_kick_initial_poll_swallows_connectors_outage() -> None:
    """Creating a connector must not fail when the connectors service is down."""
    from uuid import uuid4

    with _patched_client() as patched:
        client_instance = patched.return_value.__aenter__.return_value
        client_instance.post = AsyncMock(
            side_effect=httpx.ConnectError("connection refused")
        )
        await _kick_initial_poll(uuid4())

    client_instance.post.assert_awaited_once()
