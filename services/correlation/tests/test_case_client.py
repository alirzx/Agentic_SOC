from __future__ import annotations

import httpx
import pytest

from app.services.case_client import CaseClient, CaseClientError


class SequenceClient:
    def __init__(self, responses: list[httpx.Response]) -> None:
        self.responses = iter(responses)
        self.calls = 0
        self.headers: list[dict[str, str]] = []

    async def post(
        self,
        _url: str,
        *,
        json: dict,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        self.calls += 1
        self.headers.append(headers or {})
        return next(self.responses)


@pytest.mark.asyncio
async def test_create_retries_transient_503(monkeypatch: pytest.MonkeyPatch) -> None:
    transport = SequenceClient(
        [
            httpx.Response(503, text='{"detail":"Database error"}'),
            httpx.Response(503, text='{"detail":"Database error"}'),
            httpx.Response(201, json={"id": "case-1", "created": True}),
        ]
    )
    client = CaseClient(base_url="http://api.local")
    client._client = transport  # type: ignore[assignment]

    monkeypatch.setattr("app.services.case_client.asyncio.sleep", lambda _seconds: _sleep())

    body = await client.create_from_correlation(
        {"campaign_key": "attack-chain|host:test", "related_alert_ids": ["alert-1"]}
    )

    assert body == {"id": "case-1", "created": True}
    assert transport.calls == 3


def test_headers_use_shared_internal_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.services.case_client.settings.internal_token", "internal-correlation-secret")

    assert CaseClient(base_url="http://api.local")._headers() == {
        "Content-Type": "application/json",
        "Authorization": "Bearer internal-correlation-secret",
    }


@pytest.mark.asyncio
async def test_create_sends_tenant_hint_header() -> None:
    transport = SequenceClient([httpx.Response(201, json={"id": "case-1", "created": True})])
    client = CaseClient(base_url="http://api.local")
    client._client = transport  # type: ignore[assignment]

    await client.create_from_correlation(
        {
            "campaign_key": "attack-chain|host:test",
            "related_alert_ids": ["alert-1"],
            "tenant_id_hint": "153d548e-0a21-4c69-94ae-561817e2ec63",
        }
    )

    assert transport.headers == [{"X-Tenant-Id": "153d548e-0a21-4c69-94ae-561817e2ec63"}]


@pytest.mark.asyncio
async def test_create_omits_invalid_tenant_hint_header() -> None:
    transport = SequenceClient([httpx.Response(201, json={"id": "case-1", "created": True})])
    client = CaseClient(base_url="http://api.local")
    client._client = transport  # type: ignore[assignment]

    await client.create_from_correlation(
        {
            "campaign_key": "attack-chain|host:test",
            "related_alert_ids": ["alert-1"],
            "tenant_id_hint": "not-a-uuid",
        }
    )

    assert transport.headers == [{}]


async def _sleep() -> None:
    return None


@pytest.mark.asyncio
async def test_create_does_not_retry_validation_error() -> None:
    transport = SequenceClient(
        [httpx.Response(422, text='{"detail":{"error":"single_alert_campaign"}}')]
    )
    client = CaseClient(base_url="http://api.local")
    client._client = transport  # type: ignore[assignment]

    with pytest.raises(CaseClientError, match="HTTP 422"):
        await client.create_from_correlation(
            {"campaign_key": "attack-chain|host:test", "related_alert_ids": ["alert-1"]}
        )

    assert transport.calls == 1
