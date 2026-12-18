"""Future IP↔Host inventory resolution hook.

This module intentionally provides no live resolution. It establishes a typed,
replaceable interface without reading denormalized alert columns or fabricating
host evidence from an IP address.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class AssetResolution:
    ip: str
    host: str | None = None
    resolved: bool = False
    status: str = "not_configured"


class AssetResolver(Protocol):
    def resolve_ip_to_host(self, ip: str) -> AssetResolution:
        """Return future inventory resolution for an IP, if configured."""

    def resolve_host_to_ip(self, host: str) -> AssetResolution:
        """Return future inventory resolution for a Host, if configured."""


class NoopAssetResolver:
    """Default resolver that explicitly does not synthesize asset evidence."""

    def resolve_ip_to_host(self, ip: str) -> AssetResolution:
        return AssetResolution(ip=ip)

    def resolve_host_to_ip(self, host: str) -> AssetResolution:
        return AssetResolution(ip="", host=host)
