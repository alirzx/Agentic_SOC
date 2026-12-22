from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from app.api.v1.deps import AuthUser, DBSession
from app.services.mitre_catalog import (
    list_mitre_tactics,
    list_mitre_techniques,
    resolve_mitre_technique,
)

router = APIRouter(prefix="/mitre", tags=["mitre"])


class MitreTacticResponse(BaseModel):
    domain: str
    external_id: str
    stix_id: str
    name: str
    shortname: str
    description: str | None = None
    url: str | None = None
    deprecated: bool
    revoked: bool


class MitreTechniqueResponse(BaseModel):
    domain: str
    external_id: str
    stix_id: str
    name: str
    description: str | None = None
    is_subtechnique: bool
    parent_external_id: str | None = None
    url: str | None = None
    platforms: list[str] = Field(default_factory=list)
    data_sources: list[str] = Field(default_factory=list)
    mitre_version: str | None = None
    deprecated: bool
    revoked: bool
    tactics: list[dict[str, Any]] = Field(default_factory=list)


@router.get("/tactics", response_model=list[MitreTacticResponse])
async def get_mitre_tactics(
    db: DBSession,
    current_user: AuthUser,
    domain: str | None = Query(default=None),
) -> list[MitreTacticResponse]:
    del current_user
    rows = await list_mitre_tactics(db, domain=domain)
    return [MitreTacticResponse.model_validate(row) for row in rows]


@router.get("/techniques", response_model=list[MitreTechniqueResponse])
async def get_mitre_techniques(
    db: DBSession,
    current_user: AuthUser,
    domain: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=1000, ge=1, le=5000),
) -> list[MitreTechniqueResponse]:
    del current_user
    rows = await list_mitre_techniques(db, domain=domain, search=search, limit=limit)
    return [MitreTechniqueResponse.model_validate(row) for row in rows]


@router.get("/techniques/{technique_id}", response_model=MitreTechniqueResponse)
async def get_mitre_technique(
    technique_id: str,
    db: DBSession,
    current_user: AuthUser,
    domain: str | None = Query(default=None),
) -> MitreTechniqueResponse:
    del current_user
    row = await resolve_mitre_technique(db, technique_id, domain=domain)
    if not row:
        raise HTTPException(status_code=404, detail="MITRE technique not found")
    return MitreTechniqueResponse.model_validate(row)


@router.get("/resolve/{technique_id}", response_model=MitreTechniqueResponse)
async def resolve_mitre_technique_id(
    technique_id: str,
    db: DBSession,
    current_user: AuthUser,
    domain: str | None = Query(default=None),
) -> MitreTechniqueResponse:
    del current_user
    row = await resolve_mitre_technique(db, technique_id, domain=domain)
    if not row:
        raise HTTPException(status_code=404, detail="MITRE technique not found")
    return MitreTechniqueResponse.model_validate(row)
