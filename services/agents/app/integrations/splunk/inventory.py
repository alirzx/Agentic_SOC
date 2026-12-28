"""Weekly Splunk SIEM inventory: discover structure, store summarised map."""

from __future__ import annotations

import json
import os
import uuid
from datetime import UTC, datetime
from typing import Any

import httpx
import structlog

from app.security.credential_vault import get_vault

from .inventory_policy import discovery_queries, validate_inventory_spl

logger = structlog.get_logger()


async def _db_pool():
    # Lazy import: investigator.__init__ pulls orchestrator → siem_agent → inventory.
    from app.investigator import ledger as ledger_module

    return await ledger_module.get_pool()

_MAX_ASSETS = 200
_MAX_INDEXES = 40
_MAX_FIELDS_PER_INDEX = 40
_MAX_DATAMODELS = 80
_TIMEOUT_S = float(os.getenv("AISOC_SPLUNK_INVENTORY_TIMEOUT_S", "45"))
_MAX_RESULTS = int(os.getenv("AISOC_SPLUNK_INVENTORY_MAX_RESULTS", "500"))


def empty_inventory() -> dict[str, Any]:
    return {
        "indexes": [],
        "assets": [],
        "datamodels": [],
        "fields_by_index": {},
        "refreshed_at": None,
        "sources": [],
    }


def summarize_inventory_for_prompt(inventory: dict[str, Any] | None, *, max_chars: int = 3500) -> str:
    """Compact text block injected into LLM prompts (Case + runtime)."""
    inv = inventory or empty_inventory()
    lines: list[str] = ["SIEM STRUCTURE CATALOGUE (from weekly Splunk inventory):"]
    indexes = inv.get("indexes") or []
    if indexes:
        lines.append("Indexes / sourcetypes (prefer these in SPL):")
        for row in indexes[:25]:
            name = row.get("name") or "?"
            st = ", ".join((row.get("sourcetypes") or [])[:6])
            count = row.get("count")
            suffix = f" count≈{count}" if count is not None else ""
            lines.append(f"  - index={name} sourcetypes=[{st}]{suffix}")
    fields = inv.get("fields_by_index") or {}
    if fields:
        lines.append("Parsed fields (use real field names only):")
        for idx, names in list(fields.items())[:8]:
            lines.append(f"  - {idx}: {', '.join(names[:15])}")
    models = inv.get("datamodels") or []
    if models:
        lines.append("Datamodels: " + ", ".join(str(m) for m in models[:20]))
    assets = inv.get("assets") or []
    if assets:
        lines.append("Asset lookup samples (sai_asset_lookup):")
        for asset in assets[:8]:
            bits = [f"{k}={v}" for k, v in asset.items() if v][:4]
            if bits:
                lines.append("  - " + ", ".join(bits))
    refreshed = inv.get("refreshed_at")
    if refreshed:
        lines.append(f"Catalogue refreshed_at={refreshed}")
    if len(lines) == 1:
        lines.append("  (no catalogue yet — prefer narrow index=* only if necessary; ask for inventory refresh)")
    text = "\n".join(lines)
    return text[:max_chars]


def normalize_inventory_payload(
    *,
    tstats_rows: list[dict[str, Any]] | None = None,
    asset_rows: list[dict[str, Any]] | None = None,
    datamodel_rows: list[dict[str, Any]] | None = None,
    fieldsummary_by_index: dict[str, list[dict[str, Any]]] | None = None,
    refreshed_at: datetime | None = None,
) -> dict[str, Any]:
    """Collapse raw Splunk rows into the stored inventory JSON shape."""
    index_map: dict[str, dict[str, Any]] = {}
    for row in tstats_rows or []:
        idx = str(row.get("index") or "").strip()
        if not idx:
            continue
        entry = index_map.setdefault(idx, {"name": idx, "sourcetypes": [], "sources": [], "count": 0})
        st = str(row.get("sourcetype") or "").strip()
        if st and st not in entry["sourcetypes"]:
            entry["sourcetypes"].append(st)
        src = str(row.get("source") or "").strip()
        if src and src not in entry["sources"]:
            entry["sources"].append(src)
        try:
            entry["count"] = int(entry["count"]) + int(float(row.get("count") or 0))
        except (TypeError, ValueError):
            pass
    indexes = sorted(index_map.values(), key=lambda r: (-int(r.get("count") or 0), r["name"]))[:_MAX_INDEXES]
    for entry in indexes:
        entry["sourcetypes"] = entry["sourcetypes"][:20]
        entry["sources"] = entry["sources"][:20]

    assets: list[dict[str, str]] = []
    for row in asset_rows or []:
        if not isinstance(row, dict):
            continue
        asset: dict[str, str] = {}
        for key in ("ip", "nt_host", "dns", "owner", "priority", "category", "city", "country"):
            val = row.get(key)
            if val is not None and str(val).strip():
                asset[key] = str(val).strip()[:120]
        if asset:
            assets.append(asset)
        if len(assets) >= _MAX_ASSETS:
            break

    datamodels: list[str] = []
    for row in datamodel_rows or []:
        title = row.get("title") or row.get("name")
        if title and str(title) not in datamodels:
            datamodels.append(str(title)[:120])
        if len(datamodels) >= _MAX_DATAMODELS:
            break

    fields_by_index: dict[str, list[str]] = {}
    for idx, rows in (fieldsummary_by_index or {}).items():
        names: list[str] = []
        for row in rows:
            field = str(row.get("field") or row.get("column") or "").strip()
            if field and not field.startswith("_") and field not in names:
                names.append(field[:80])
            if len(names) >= _MAX_FIELDS_PER_INDEX:
                break
        if names:
            fields_by_index[str(idx)[:80]] = names

    ts = refreshed_at or datetime.now(UTC)
    return {
        "indexes": indexes,
        "assets": assets,
        "datamodels": datamodels,
        "fields_by_index": fields_by_index,
        "refreshed_at": ts.isoformat(),
        "sources": ["tstats", "sai_asset_lookup", "fieldsummary", "datamodel_rest"],
    }


class _TokenSplunkClient:
    """Ones-shot search against a connector-scoped Splunk (Bearer token)."""

    def __init__(self, *, base_url: str, token: str, ssl_verify: bool = True, username="", password="", connector_id=None) -> None:
        self._base = base_url.rstrip("/")
        self.connector_id = connector_id
        self._basic = httpx.BasicAuth(username, password) if username and password else None
        self._token = "" if self._basic else token
        self._verify = ssl_verify

    async def search(self, spl: str, *, earliest: str = "-7d", latest: str = "now") -> list[dict[str, Any]]:
        async with httpx.AsyncClient(timeout=_TIMEOUT_S, verify=self._verify) as client:
            resp = await client.post(
                f"{self._base}/services/search/jobs",
                auth=self._basic,
                headers={
                    **({"Authorization": f"Bearer {self._token}"} if self._token else {}),
                    "Content-Type": "application/x-www-form-urlencoded",
                },
                data={
                    "search": spl if spl.lstrip().startswith("|") or spl.lower().startswith("search ") else f"search {spl}",
                    "output_mode": "json",
                    "exec_mode": "oneshot",
                    "earliest_time": earliest,
                    "latest_time": latest,
                    "count": str(_MAX_RESULTS),
                },
            )
            resp.raise_for_status()
            data = resp.json()
            if not isinstance(data, dict):
                raise ValueError("invalid_splunk_result")
            results = data.get("results")
            messages = data.get("messages")
            if messages is None:
                messages = []
            if not isinstance(messages, list) or any(not isinstance(m, dict) for m in messages):
                raise ValueError("invalid_splunk_result")
            if (not isinstance(results, list) or any(not isinstance(row, dict) for row in results)
                    or any(m.get("type") in {"ERROR", "FATAL"} for m in messages)):
                raise ValueError("invalid_splunk_result")
            return list(results)[:_MAX_RESULTS]


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
            return parsed if isinstance(parsed, dict) else {}
        except (TypeError, ValueError):
            return {}
    return {}


async def list_enabled_splunk_connectors() -> list[dict[str, Any]]:
    pool = await _db_pool()
    if pool is None:
        return []
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            """
            SELECT id, tenant_id, auth_config, connector_config
              FROM connectors
             WHERE connector_type = 'splunk'
               AND COALESCE(is_enabled, TRUE) = TRUE
            """
        )
    out: list[dict[str, Any]] = []
    vault = get_vault()
    if vault is None:
        return []
    for row in rows:
        auth = _as_dict(row["auth_config"])
        cfg = _as_dict(row["connector_config"])
        if vault is not None:
            try:
                auth = vault.decrypt_dict(auth)
            except Exception:  # noqa: BLE001
                logger.warning("siem_inventory.decrypt_failed", connector_id=str(row["id"]))
                continue
        merged = {**cfg, **auth}
        base_url = str(merged.get("base_url") or "").strip()
        username = str(merged.get("username") or "").strip()
        password = str(auth.get("password") or "")
        token = str(auth.get("token") or "").strip()
        if not base_url or not (token or (username and password)):
            continue
        out.append(
            {
                "connector_id": row["id"],
                "tenant_id": row["tenant_id"],
                "base_url": base_url,
                "token": token, "username": username, "password": password,
                "ssl_verify": bool(merged.get("ssl_verify", True)),
            }
        )
    return out


async def load_inventory(*, tenant_id: uuid.UUID | str, connector_id: uuid.UUID | str | None = None) -> dict[str, Any] | None:
    pool = await _db_pool()
    if pool is None:
        return None
    tid = uuid.UUID(str(tenant_id))
    async with pool.acquire() as conn:
        if connector_id:
            row = await conn.fetchrow(
                """
                SELECT inventory FROM splunk_siem_inventory
                 WHERE tenant_id = $1 AND connector_id = $2
                """,
                tid,
                uuid.UUID(str(connector_id)),
            )
        else:
            row = await conn.fetchrow(
                """
                SELECT inventory FROM splunk_siem_inventory
                 WHERE tenant_id = $1
                 ORDER BY refreshed_at DESC
                 LIMIT 1
                """,
                tid,
            )
    if row is None:
        return None
    inv = row["inventory"]
    if isinstance(inv, str):
        try:
            inv = json.loads(inv)
        except (TypeError, ValueError):
            return None
    return inv if isinstance(inv, dict) else None


async def save_inventory(
    *,
    tenant_id: uuid.UUID | str,
    connector_id: uuid.UUID | str,
    inventory: dict[str, Any],
    status: str = "ok",
    error: str | None = None,
) -> None:
    pool = await _db_pool()
    if pool is None:
        return
    tid = uuid.UUID(str(tenant_id))
    cid = uuid.UUID(str(connector_id))
    now = datetime.now(UTC)
    payload = dict(inventory)
    payload.setdefault("refreshed_at", now.isoformat())
    async with pool.acquire() as conn:
        await conn.execute(
            """
            INSERT INTO splunk_siem_inventory
                (id, tenant_id, connector_id, inventory, status, error, refreshed_at, created_at, updated_at)
            VALUES
                ($1, $2, $3, $4::jsonb, $5, $6, $7, $7, $7)
            ON CONFLICT (tenant_id, connector_id) DO UPDATE SET
                inventory = EXCLUDED.inventory,
                status = EXCLUDED.status,
                error = EXCLUDED.error,
                refreshed_at = EXCLUDED.refreshed_at,
                updated_at = EXCLUDED.updated_at
            """,
            uuid.uuid4(),
            tid,
            cid,
            json.dumps(payload),
            status,
            error,
            now,
        )


async def refresh_connector_inventory(connector: dict[str, Any]) -> dict[str, Any]:
    """Run discovery SPLs for one connector and persist the summarised map."""
    client = _TokenSplunkClient(
        base_url=connector["base_url"],
        token=connector["token"],
        username=connector.get("username", ""), password=connector.get("password", ""),
        ssl_verify=bool(connector.get("ssl_verify", True)),
    )
    tstats_rows: list[dict[str, Any]] = []
    asset_rows: list[dict[str, Any]] = []
    datamodel_rows: list[dict[str, Any]] = []
    fieldsummary_by_index: dict[str, list[dict[str, Any]]] = {}
    errors: list[str] = []

    # Pass 1: surface + assets + datamodels (no fieldsummary yet).
    for purpose, spl in discovery_queries(top_indexes=[]):
        try:
            validate_inventory_spl(spl)
            rows = await client.search(spl, earliest="-7d")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{purpose}:{type(exc).__name__}")
            logger.warning("siem_inventory.query_failed", purpose=purpose, error=type(exc).__name__)
            continue
        if purpose == "log_surface":
            tstats_rows = rows
        elif purpose == "asset_lookup":
            asset_rows = rows
        elif purpose == "datamodel_rest":
            datamodel_rows = rows

    top_indexes = [
        str(r.get("name"))
        for r in sorted(
            (
                {"name": str(row.get("index") or ""), "count": row.get("count") or 0}
                for row in tstats_rows
                if row.get("index")
            ),
            key=lambda x: -int(float(x.get("count") or 0)),
        )
    ]
    # Deduplicate while preserving order.
    seen: set[str] = set()
    unique_indexes: list[str] = []
    for name in top_indexes:
        if name and name not in seen:
            seen.add(name)
            unique_indexes.append(name)

    for purpose, spl in discovery_queries(top_indexes=unique_indexes, max_fieldsummary=3):
        if purpose != "fieldsummary":
            continue
        idx = spl.split("index=", 1)[-1].split("|", 1)[0].strip()
        try:
            validate_inventory_spl(spl)
            rows = await client.search(spl, earliest="-24h")
            fieldsummary_by_index[idx] = rows
        except Exception as exc:  # noqa: BLE001
            errors.append(f"fieldsummary:{idx}:{type(exc).__name__}")
            logger.warning("siem_inventory.fieldsummary_failed", index=idx, error=type(exc).__name__)

    inventory = normalize_inventory_payload(
        tstats_rows=tstats_rows,
        asset_rows=asset_rows,
        datamodel_rows=datamodel_rows,
        fieldsummary_by_index=fieldsummary_by_index,
    )
    status = "ok" if not errors else ("partial" if inventory.get("indexes") or inventory.get("assets") else "error")
    await save_inventory(
        tenant_id=connector["tenant_id"],
        connector_id=connector["connector_id"],
        inventory=inventory,
        status=status,
        error="; ".join(errors)[:2000] if errors else None,
    )
    return {"status": status, "inventory": inventory, "errors": errors}


async def refresh_all_enabled() -> dict[str, Any]:
    connectors = await list_enabled_splunk_connectors()
    results = []
    for connector in connectors:
        try:
            result = await refresh_connector_inventory(connector)
            results.append(
                {
                    "connector_id": str(connector["connector_id"]),
                    "tenant_id": str(connector["tenant_id"]),
                    "status": result["status"],
                    "errors": result.get("errors") or [],
                }
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "siem_inventory.refresh_connector_failed",
                connector_id=str(connector.get("connector_id")),
                error=type(exc).__name__,
            )
            results.append(
                {
                    "connector_id": str(connector.get("connector_id")),
                    "status": "error",
                    "errors": [type(exc).__name__],
                }
            )
    return {"refreshed": len(results), "results": results}
