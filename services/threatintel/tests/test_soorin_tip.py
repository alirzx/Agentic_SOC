"""Unit tests for the Soorin TIP feed client (normalize + type map)."""

from __future__ import annotations

import pytest

from app.clients.soorin_tip import SoorinTipClient


def _sample_indicator(**overrides):
    base = {
        "id": "ffc99b9a-eaab-4260-8773-c72c4ef791c0",
        "pattern_type": "stix",
        "pattern": "[url:value = 'https://evil.example/payload.ps1']",
        "name": "https://evil.example/payload.ps1",
        "valid_from": "2026-09-29T07:09:10Z",
        "created": "2026-09-29T07:09:10Z",
        "modified": "2026-10-28T12:52:59.342000Z",
        "confidence": 100,
        "x_opencti_score": 80,
        "x_opencti_main_observable_type": "Url",
        "x_opencti_observable_values": [
            {"type": "Url", "value": "https://evil.example/payload.ps1"}
        ],
        "revoked": False,
        "labels": ["malware"],
    }
    base.update(overrides)
    return base


def test_extract_url_ioc():
    client = SoorinTipClient(base_url="http://tip.local/api/license/feed/indicator/", api_key="x")
    iocs = client.extract_iocs([_sample_indicator()])
    assert len(iocs) == 1
    assert iocs[0]["type"] == "url"
    assert iocs[0]["value"] == "https://evil.example/payload.ps1"
    assert iocs[0]["source"] == "soorin-tip"
    assert iocs[0]["confidence"] == 100
    assert "soorin-tip" in iocs[0]["tags"]
    assert "malware" in iocs[0]["tags"]


def test_extract_keeps_revoked_license_feed_rows():
    # TIP stamps revoked=True on published rows; we still need them for match.
    client = SoorinTipClient(base_url="http://tip.local", api_key="x")
    iocs = client.extract_iocs([_sample_indicator(revoked=True)])
    assert len(iocs) == 1
    assert iocs[0]["revoked"] is True


def test_extract_ipv4_and_domain():
    client = SoorinTipClient(base_url="http://tip.local", api_key="x")
    indicators = [
        _sample_indicator(
            id="1",
            x_opencti_main_observable_type="IPv4-Addr",
            x_opencti_observable_values=[{"type": "IPv4-Addr", "value": "1.2.3.4"}],
            name="1.2.3.4",
            pattern="[ipv4-addr:value = '1.2.3.4']",
        ),
        _sample_indicator(
            id="2",
            x_opencti_main_observable_type="Domain-Name",
            x_opencti_observable_values=[{"type": "Domain-Name", "value": "bad.example"}],
            name="bad.example",
            pattern="[domain-name:value = 'bad.example']",
        ),
    ]
    iocs = client.extract_iocs(indicators)
    types = {i["type"] for i in iocs}
    values = {i["value"] for i in iocs}
    assert types == {"ipv4-addr", "domain-name"}
    assert values == {"1.2.3.4", "bad.example"}


def test_feed_url_normalization():
    c1 = SoorinTipClient(base_url="http://tip.local:8888", api_key="x")
    assert c1._feed_url.endswith("/api/license/feed/indicator/")
    c2 = SoorinTipClient(
        base_url="http://tip.local:8888/api/license/feed/indicator/",
        api_key="x",
    )
    assert c2._feed_url == "http://tip.local:8888/api/license/feed/indicator/"


@pytest.mark.asyncio
async def test_iter_indicators_pages_full_24h_window(monkeypatch):
    """Daily window mode must walk every TIP page (~100/page), not stop at one."""
    from datetime import UTC, datetime, timedelta

    now = datetime.now(UTC)
    pages = [
        {
            "results": [
                _sample_indicator(
                    id=f"p0-{i}",
                    created=(now - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    name=f"https://evil.example/p0-{i}",
                    x_opencti_observable_values=[
                        {"type": "Url", "value": f"https://evil.example/p0-{i}"}
                    ],
                )
                for i in range(100)
            ],
            "cursor": {"last_ioc_id": "c0", "last_ioc_created_at": "t0"},
        },
        {
            "results": [
                _sample_indicator(
                    id=f"p1-{i}",
                    created=(now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    name=f"https://evil.example/p1-{i}",
                    x_opencti_observable_values=[
                        {"type": "Url", "value": f"https://evil.example/p1-{i}"}
                    ],
                )
                for i in range(100)
            ],
            "cursor": {"last_ioc_id": "c1", "last_ioc_created_at": "t1"},
        },
        {"results": [], "cursor": {"last_ioc_id": "c1", "last_ioc_created_at": "t1"}},
        {"results": [], "cursor": {"last_ioc_id": "c1", "last_ioc_created_at": "t1"}},
    ]

    client = SoorinTipClient(base_url="http://tip.local/api/license/feed/indicator/", api_key="x")

    async def _fake_load():
        return {
            "last_ioc_id": "start",
            "last_ioc_created_at": "t-start",
            "backfill_complete": "True",
        }

    saved: list[dict] = []

    async def _fake_save(**kwargs):
        saved.append(kwargs)

    idx = {"n": 0}

    async def _fake_fetch(_http, cursor=None):
        i = idx["n"]
        idx["n"] += 1
        return pages[min(i, len(pages) - 1)]

    monkeypatch.setattr(client, "load_cursor", _fake_load)
    monkeypatch.setattr(client, "save_cursor", _fake_save)
    monkeypatch.setattr(client, "fetch_page", _fake_fetch)

    iocs, stats = await client.iter_indicators(window_hours=24, backfill_days=None, resume=True)
    assert stats["pages"] >= 3
    assert stats["window_hours"] == 24
    assert len(iocs) == 200

