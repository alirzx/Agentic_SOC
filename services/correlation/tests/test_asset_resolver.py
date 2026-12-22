"""Tests for the future IP↔Host asset resolver hook."""

from app.services.asset_resolver import NoopAssetResolver


def test_noop_asset_resolver_does_not_synthesize_host_evidence():
    resolver = NoopAssetResolver()

    resolution = resolver.resolve_ip_to_host("10.0.1.15")

    assert resolution.ip == "10.0.1.15"
    assert resolution.host is None
    assert resolution.resolved is False
    assert resolution.status == "not_configured"


def test_noop_asset_resolver_does_not_synthesize_ip_evidence():
    resolver = NoopAssetResolver()

    resolution = resolver.resolve_host_to_ip("mswin-adfs.attackrange.local")

    assert resolution.ip == ""
    assert resolution.host == "mswin-adfs.attackrange.local"
    assert resolution.resolved is False
    assert resolution.status == "not_configured"
