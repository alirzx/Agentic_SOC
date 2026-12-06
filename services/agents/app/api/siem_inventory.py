"""HTTP surface for Splunk SIEM inventory refresh / read."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from app.integrations.splunk.inventory import (
    list_enabled_splunk_connectors,
    load_inventory,
    refresh_all_enabled,
    refresh_connector_inventory,
)

router = APIRouter(prefix="/siem-inventory", tags=["siem-inventory"])


class InventoryRefreshBody(BaseModel):
    connector_id: uuid.UUID | None = Field(
        default=None,
        description="When set, refresh only this Splunk connector; otherwise all enabled.",
    )


@router.get("")
async def get_inventory(
    tenant_id: str = Query(..., min_length=1),
    connector_id: uuid.UUID | None = None,
) -> dict[str, Any]:
    inv = await load_inventory(tenant_id=tenant_id, connector_id=connector_id)
    if inv is None:
        raise HTTPException(status_code=404, detail="No SIEM inventory for this tenant/connector")
    return {"tenant_id": tenant_id, "connector_id": str(connector_id) if connector_id else None, "inventory": inv}


@router.post("/refresh")
async def refresh_inventory(body: InventoryRefreshBody | None = None) -> dict[str, Any]:
    body = body or InventoryRefreshBody()
    if body.connector_id is None:
        return await refresh_all_enabled()
    connectors = await list_enabled_splunk_connectors()
    match = next((c for c in connectors if c["connector_id"] == body.connector_id), None)
    if match is None:
        raise HTTPException(status_code=404, detail="Enabled Splunk connector not found")
    result = await refresh_connector_inventory(match)
    return {
        "refreshed": 1,
        "results": [
            {
                "connector_id": str(match["connector_id"]),
                "tenant_id": str(match["tenant_id"]),
                "status": result["status"],
                "errors": result.get("errors") or [],
            }
        ],
    }
