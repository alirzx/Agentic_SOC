"""Soorin TIP (OpenCTI-style license feed) client — API-vendored copy.

Polls ``/api/license/feed/indicator/`` with ``X-Api-Key`` auth and
cursor-based pagination (``last_ioc_id`` + ``last_ioc_created_at``).
Keep behaviour aligned with ``services/threatintel/app/clients/soorin_tip.py``.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import redis.asyncio as aioredis
import structlog

logger = structlog.get_logger(__name__)

_CURSOR_KEY = "threatintel:soorin_tip:cursor"
_SOURCE = "soorin-tip"

# OpenCTI main_observable_type / observable.type → pipeline IOC type
_TYPE_MAP: dict[str, str] = {
    "ipv4-addr": "ipv4-addr",
    "ipv4": "ipv4-addr",
    "ip": "ipv4-addr",
    "ipv6-addr": "ipv6-addr",
    "ipv6": "ipv6-addr",
    "domain-name": "domain-name",
    "domain": "domain-name",
    "hostname": "domain-name",
    "url": "url",
    "uri": "url",
    "email-addr": "email-addr",
    "email": "email-addr",
    "file": "file-hash:SHA-256",
    "stixfile": "file-hash:SHA-256",
    "file-md5": "file-hash:MD5",
    "file-sha1": "file-hash:SHA-1",
    "file-sha256": "file-hash:SHA-256",
    "md5": "file-hash:MD5",
    "sha1": "file-hash:SHA-1",
    "sha256": "file-hash:SHA-256",
    "artifact": "file-hash:SHA-256",
    "mutex": "mutex",
    "process": "process",
    "x509-certificate": "x509-certificate",
    "autonomous-system": "autonomous-system",
    "mac-addr": "mac-addr",
    "user-agent": "user-agent",
    "cryptocurrency-wallet": "cryptocurrency-wallet",
}


class SoorinTipClient:
    """Async client for the Soorin TIP license indicator feed."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        redis: aioredis.Redis | None = None,
        timeout: float = 60.0,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        # Accept either bare feed root or full indicator path.
        if not self._base_url.endswith("/indicator"):
            if self._base_url.endswith("/feed"):
                self._feed_url = f"{self._base_url}/indicator/"
            elif "/feed/indicator" in self._base_url:
                self._feed_url = self._base_url if self._base_url.endswith("/") else f"{self._base_url}/"
            else:
                self._feed_url = f"{self._base_url}/api/license/feed/indicator/"
        else:
            self._feed_url = self._base_url if self._base_url.endswith("/") else f"{self._base_url}/"

        self._headers = {
            "X-Api-Key": api_key,
            "Accept": "application/json",
        }
        self._timeout = timeout
        self._redis = redis

    async def load_cursor(self) -> dict[str, str] | None:
        """Return the persisted pagination cursor, if any."""
        if self._redis is None:
            return None
        raw = await self._redis.get(_CURSOR_KEY)
        if not raw:
            return None
        try:
            data = json.loads(raw if isinstance(raw, str) else raw.decode())
        except (TypeError, ValueError, json.JSONDecodeError):
            return None
        if not isinstance(data, dict):
            return None
        last_id = data.get("last_ioc_id")
        last_created = data.get("last_ioc_created_at")
        if not last_id or not last_created:
            return None
        return {
            "last_ioc_id": str(last_id),
            "last_ioc_created_at": str(last_created),
            "backfill_complete": str(bool(data.get("backfill_complete", False))),
        }

    async def save_cursor(
        self,
        *,
        last_ioc_id: str,
        last_ioc_created_at: str,
        backfill_complete: bool = False,
    ) -> None:
        """Persist cursor so the next poll resumes without re-fetching."""
        if self._redis is None:
            return
        payload = json.dumps(
            {
                "last_ioc_id": last_ioc_id,
                "last_ioc_created_at": last_ioc_created_at,
                "backfill_complete": backfill_complete,
                "updated_at": datetime.now(UTC).isoformat(),
            }
        )
        await self._redis.set(_CURSOR_KEY, payload)

    async def fetch_page(
        self,
        client: httpx.AsyncClient,
        cursor: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Fetch one page of indicators; returns the raw JSON body."""
        params: dict[str, str] = {}
        if cursor and cursor.get("last_ioc_id") and cursor.get("last_ioc_created_at"):
            params["last_ioc_id"] = cursor["last_ioc_id"]
            params["last_ioc_created_at"] = cursor["last_ioc_created_at"]

        resp = await client.get(self._feed_url, params=params or None)
        resp.raise_for_status()
        return resp.json()

    async def iter_indicators(
        self,
        *,
        max_pages: int = 10_000,
        backfill_days: int | None = 90,
        window_hours: int | None = None,
        resume: bool = True,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """
        Walk the feed from the saved cursor (or the start) and return
        normalized IOC dicts ready for ingest.

        Modes
        -----
        * First run (no cursor): skip pages older than ``backfill_days``, then
          consume forward until the feed is drained.
        * Daily run (``window_hours``, default 24): resume the cursor and page
          through **every** remaining page (TIP commonly returns ~100 IOCs per
          page) keeping only indicators created inside the rolling window.

        Returns ``(iocs, stats)``.
        """
        cursor = await self.load_cursor() if resume else None
        backfill_complete = bool(cursor and cursor.get("backfill_complete") == "True")

        # Prefer an explicit daily window once backfill has finished.
        use_window = (
            window_hours is not None
            and window_hours > 0
            and (backfill_complete or cursor is not None)
        )
        skip_until: datetime | None = None
        keep_since: datetime | None = None
        if use_window:
            keep_since = datetime.now(UTC) - timedelta(hours=window_hours)
        elif backfill_days is not None and backfill_days > 0 and not backfill_complete and cursor is None:
            skip_until = datetime.now(UTC) - timedelta(days=backfill_days)

        all_iocs: list[dict[str, Any]] = []
        pages = 0
        empty_streak = 0
        last_cursor = cursor
        prev_cursor_key: tuple[str, str] | None = None

        async with httpx.AsyncClient(headers=self._headers, timeout=self._timeout) as client:
            while pages < max_pages:
                try:
                    body = await self.fetch_page(client, last_cursor)
                except Exception as exc:
                    logger.error("soorin_tip.fetch_failed", page=pages, error=str(exc))
                    break

                results = body.get("results") or []
                pages += 1
                new_cursor = body.get("cursor") or {}
                new_cursor_key = (
                    (str(new_cursor.get("last_ioc_id") or ""), str(new_cursor.get("last_ioc_created_at") or ""))
                    if new_cursor.get("last_ioc_id") and new_cursor.get("last_ioc_created_at")
                    else None
                )

                if not results:
                    empty_streak += 1
                    if empty_streak >= 2:
                        backfill_complete = True
                        break
                    if new_cursor_key and new_cursor_key != prev_cursor_key:
                        last_cursor = {
                            "last_ioc_id": new_cursor_key[0],
                            "last_ioc_created_at": new_cursor_key[1],
                        }
                        prev_cursor_key = new_cursor_key
                        continue
                    backfill_complete = True
                    break

                empty_streak = 0
                page_iocs = self.extract_iocs(results)

                if skip_until is not None and not backfill_complete:
                    # Drop indicators older than the initial backfill window; keep paging.
                    kept: list[dict[str, Any]] = []
                    for ioc in page_iocs:
                        seen = _parse_dt(ioc.get("first_seen") or ioc.get("created"))
                        if seen is None or seen >= skip_until:
                            kept.append(ioc)
                    page_iocs = kept
                    # Once we see any in-window IOC, subsequent pages are newer.
                    if kept:
                        skip_until = None

                if keep_since is not None:
                    page_iocs = [
                        ioc
                        for ioc in page_iocs
                        if (
                            (seen := _parse_dt(ioc.get("first_seen") or ioc.get("created"))) is None
                            or seen >= keep_since
                        )
                    ]

                all_iocs.extend(page_iocs)

                if new_cursor_key is None:
                    # No cursor progress — avoid infinite loop.
                    backfill_complete = True
                    break
                if new_cursor_key == prev_cursor_key:
                    logger.warning("soorin_tip.cursor_stalled", page=pages, cursor=new_cursor_key[0])
                    backfill_complete = True
                    break

                last_cursor = {
                    "last_ioc_id": new_cursor_key[0],
                    "last_ioc_created_at": new_cursor_key[1],
                }
                prev_cursor_key = new_cursor_key
                await self.save_cursor(
                    last_ioc_id=last_cursor["last_ioc_id"],
                    last_ioc_created_at=last_cursor["last_ioc_created_at"],
                    backfill_complete=backfill_complete,
                )

                # Upstream often reports has_more=False even when more pages exist;
                # rely on empty results / unchanged cursor instead of pagination flag.
                license_info = body.get("license") or {}
                remaining = license_info.get("daily_ioc_count_remaining")
                if isinstance(remaining, int) and remaining <= 0:
                    logger.warning("soorin_tip.daily_quota_exhausted", remaining=remaining)
                    break

        if last_cursor and last_cursor.get("last_ioc_id") and pages > 0:
            # Only persist completion after at least one successful page fetch.
            await self.save_cursor(
                last_ioc_id=last_cursor["last_ioc_id"],
                last_ioc_created_at=last_cursor["last_ioc_created_at"],
                backfill_complete=backfill_complete,
            )

        stats = {
            "pages": pages,
            "ioc_count": len(all_iocs),
            "backfill_complete": backfill_complete,
            "window_hours": window_hours if use_window else None,
            "cursor": last_cursor,
        }
        logger.info("soorin_tip.fetch_complete", **{k: v for k, v in stats.items() if k != "cursor"})
        return all_iocs, stats

    def extract_iocs(self, indicators: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Normalize OpenCTI-style indicator objects into pipeline IOC dicts."""
        iocs: list[dict[str, Any]] = []
        for ind in indicators:
            if not isinstance(ind, dict):
                continue
            # Soorin TIP license feed commonly stamps revoked=True on published
            # indicators; skipping them leaves the store empty. Keep the flag
            # on the IOC for analysts, but still ingest for match/UI.

            source_ref = f"{_SOURCE}:{ind.get('id') or ind.get('standard_id') or ''}"
            confidence = _as_int(ind.get("confidence"), default=50)
            score = _as_int(ind.get("x_opencti_score"), default=confidence)
            description = (ind.get("description") or ind.get("name") or "")[:2000]
            created = ind.get("created") or ind.get("valid_from") or ind.get("created_at")
            modified = ind.get("modified") or ind.get("updated_at") or created
            tags = _collect_tags(ind)
            labels = ind.get("labels") or ind.get("objectLabel") or []
            if isinstance(labels, list):
                for lab in labels:
                    if isinstance(lab, str):
                        tags.append(lab)
                    elif isinstance(lab, dict) and lab.get("value"):
                        tags.append(str(lab["value"]))

            observables = ind.get("x_opencti_observable_values") or ind.get("observables") or []
            if not observables:
                # Fall back to pattern / name when observables array is empty.
                main_type = ind.get("x_opencti_main_observable_type") or ""
                value = ind.get("name") or _value_from_pattern(ind.get("pattern") or "")
                if value:
                    observables = [{"type": main_type, "value": value}]

            for obs in observables:
                if not isinstance(obs, dict):
                    continue
                value = str(obs.get("value") or "").strip()
                if not value:
                    continue
                ioc_type = self._map_type(str(obs.get("type") or ind.get("x_opencti_main_observable_type") or ""))
                if not ioc_type:
                    continue
                iocs.append(
                    {
                        "type": ioc_type,
                        "value": value,
                        "description": description,
                        "tags": sorted({*_normalize_tags(tags), _SOURCE}),
                        "source": _SOURCE,
                        "source_ref": source_ref,
                        "tlp": _tlp_from_marking(ind),
                        "confidence": max(confidence, score),
                        "first_seen": created,
                        "last_seen": modified,
                        "created": created,
                        "x_opencti_score": score,
                        "indicator_types": ind.get("indicator_types") or [],
                        "revoked": bool(ind.get("revoked")),
                    }
                )
        return iocs

    @staticmethod
    def _map_type(raw: str) -> str:
        key = raw.strip().lower().replace("_", "-").replace(" ", "-")
        if key in _TYPE_MAP:
            return _TYPE_MAP[key]
        # OpenCTI sometimes sends "IPv4-Addr" etc.
        compact = key.replace("-", "")
        for cand, mapped in _TYPE_MAP.items():
            if cand.replace("-", "") == compact:
                return mapped
        return ""


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _parse_dt(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    text = str(value).strip()
    if not text:
        return None
    try:
        # Handle trailing Z
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def _value_from_pattern(pattern: str) -> str:
    """Best-effort extract of a quoted value from a STIX pattern."""
    if "'" not in pattern:
        return ""
    try:
        return pattern.split("'")[1]
    except IndexError:
        return ""


def _collect_tags(ind: dict[str, Any]) -> list[str]:
    tags: list[str] = []
    for key in ("tags", "killChainPhases"):
        raw = ind.get(key)
        if isinstance(raw, list):
            for item in raw:
                if isinstance(item, str):
                    tags.append(item)
                elif isinstance(item, dict):
                    for field in ("value", "name", "phase_name", "kill_chain_name"):
                        if item.get(field):
                            tags.append(str(item[field]))
                            break
    return tags


def _normalize_tags(tags: list[str]) -> list[str]:
    return [t.strip() for t in tags if isinstance(t, str) and t.strip()]


def _tlp_from_marking(ind: dict[str, Any]) -> str:
    markings = ind.get("objectMarking") or ind.get("object_marking_refs") or []
    if isinstance(markings, list):
        for m in markings:
            text = ""
            if isinstance(m, str):
                text = m.lower()
            elif isinstance(m, dict):
                text = str(m.get("definition") or m.get("id") or "").lower()
            if "red" in text:
                return "red"
            if "amber" in text:
                return "amber"
            if "green" in text:
                return "green"
            if "clear" in text or "white" in text:
                return "clear"
    return "amber"
