"""Authenticated SOC workspace gateway for the fixed TKG graph read surface."""

from dataclasses import dataclass
from datetime import date, datetime
from hashlib import sha256
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import text

from app.api.v1.deps import AuthUser
from app.db.rls import TenantDBSession
from app.services.tkg.binding import Binding
from app.services.tkg.graph_gateway import GraphError, GraphGateway, Operation, select_graph_binding
from app.services.tkg.graph_contract import (
    KB,
    EntityDetail,
    EntitySearch,
    Evidence,
    History,
    Neighborhood,
    Ontology,
    Overview,
    Proof,
    ViolationProof,
)

router = APIRouter(prefix="/tkg", tags=["tkg-graph"])
NO_CACHE = {"Cache-Control": "private, no-store"}


class GraphSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AISOC_TKG_GRAPH_", env_ignore_empty=True)

    enabled: bool = False
    proofs_enabled: bool = False
    workspace_kb_enabled: bool = False
    bindings: dict[UUID, UUID] = Field(default_factory=dict)
    refresh_seconds: int = Field(default=20, ge=10, le=120)


class BindingStatus(BaseModel):
    enabled: bool
    state: str
    workspace_id: UUID
    knowledge_base: KB | None = None
    access: str | None = None
    refresh_seconds: int | None = None
    binding_generation: str | None = None


class GraphQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")


class KnowledgeTime(GraphQuery):
    as_of: str | None = Field(default=None, max_length=40)

    @field_validator("as_of", "at", check_fields=False)
    @classmethod
    def validate_time(cls, value: str | None) -> str | None:
        if value is None:
            return value
        if len(value) == 10:
            date.fromisoformat(value)
        elif datetime.fromisoformat(value).utcoffset() is None:
            raise ValueError("use an RFC3339 timestamp with an offset or a date")
        return value


class GraphTime(KnowledgeTime):
    at: str | None = Field(default=None, max_length=40)


class OverviewQuery(GraphTime):
    limit: int = Field(default=150, ge=10, le=1000)


class NeighborhoodQuery(GraphTime):
    entity: UUID
    hops: int = Field(default=2, ge=1, le=2)


class EntitySearchQuery(KnowledgeTime):
    q: str = Field(max_length=512)
    limit: int = Field(default=10, ge=1, le=100)
    offset: int = Field(default=0, ge=0, le=1000000)


class HistoryQuery(GraphQuery):
    page: int = Field(default=0, ge=0, le=1000000)
    per: int = Field(default=30, ge=1, le=200)


@dataclass
class GraphAccess:
    workspace_id: UUID
    settings: GraphSettings | None
    binding: Binding | None = None
    error: GraphError | None = None


def binding_generation(binding: Binding) -> str:
    # The binding row's routing tuple is immutable. Rotation can replace a
    # credential without changing any graph resource identity.
    return sha256(binding.id.bytes + binding.tenant_id.bytes + binding.kb_id.bytes).hexdigest()


async def graph_access(
    user: AuthUser,
    db: TenantDBSession,
    workspace_header: Annotated[UUID | None, Header(alias="X-Tenant-Id")] = None,
    expected_binding: Annotated[str | None, Header(alias="X-Graph-Binding", max_length=64)] = None,
) -> GraphAccess:
    # Dependency resolution verifies the signed workspace and current membership.
    if not user.explicit_workspace or user.scopes is not None or (workspace_header is not None and workspace_header != user.tenant_id):
        raise HTTPException(403, detail={"code": "workspace_access_denied"}, headers=NO_CACHE)
    await user.require_permission_db("alerts:read", db)
    try:
        settings = GraphSettings()
    except ValidationError:
        return GraphAccess(user.tenant_id, None, error=GraphError(503, "graph_configuration_invalid"))
    access = GraphAccess(user.tenant_id, settings)
    if not settings.enabled:
        access.error = GraphError(403, "graph_disabled")
        return access
    selected = settings.bindings.get(user.tenant_id)
    if settings.workspace_kb_enabled:
        ownership = (await db.execute(text("""SELECT k.*,p.state FROM workspace_tkg_provisioning p
            LEFT JOIN workspace_tkg_kbs k ON k.tenant_id=p.tenant_id AND k.canonical
            WHERE p.tenant_id=:tenant"""), {"tenant": user.tenant_id})).mappings().first()
        if not ownership:
            access.error = GraphError(503, "provisioning_pending")
            return access
        if ownership["state"] in {"conflict", "disabled"}:
            access.error = GraphError(409 if ownership["state"] == "conflict" else 403,
                                      "provisioning_" + ownership["state"])
            return access
        if not ownership["ready"] or not ownership["id"]:
            state = ownership["state"] if ownership["state"] != "ready" else "failed"
            access.error = GraphError(503, "provisioning_" + state)
            return access
        if selected is None:
            access.binding = Binding(id=ownership["id"], tenant_id=user.tenant_id,
                instance=ownership["instance"], kb_id=ownership["kb_id"], source_id=None,
                tkg_tenant=ownership["tkg_tenant"], source_system="soc", source_instance=str(user.tenant_id),
                connector_id=None)
            if expected_binding is not None and expected_binding != binding_generation(access.binding):
                access.error = GraphError(409, "binding_changed")
            return access

    rows = (
        await db.execute(
            text("""SELECT id, tenant_id, instance, kb_id, source_id, tkg_tenant,
                       source_system, source_instance, connector_id, enabled
                  FROM workspace_tkg_bindings
                 WHERE tenant_id=:tenant
                   AND (CAST(:selected AS uuid) IS NULL OR id=CAST(:selected AS uuid))
                 ORDER BY id"""),
            {"tenant": user.tenant_id, "selected": selected},
        )
    ).mappings()
    bindings = [(Binding(**{name: row[name] for name in Binding.__dataclass_fields__}), row["enabled"]) for row in rows]
    try:
        access.binding = select_graph_binding(bindings, selected)
        if expected_binding is not None and expected_binding != binding_generation(access.binding):
            access.error = GraphError(409, "binding_changed")
    except GraphError as error:
        access.error = error
    return access


Access = Annotated[GraphAccess, Depends(graph_access)]


def gateway(request: Request) -> GraphGateway:
    return request.app.state.tkg_graph_gateway


async def graph_read(
    request: Request,
    access: GraphAccess,
    operation: Operation,
    resource: UUID | None = None,
    query: GraphQuery | None = None,
) -> JSONResponse:
    error = access.error
    if not error and operation in {Operation.EVIDENCE, Operation.DERIVED, Operation.VIOLATION}:
        if not access.settings or not access.settings.proofs_enabled:
            error = GraphError(403, "graph_proofs_disabled")
    if not error and access.binding is not None:
        try:
            data = await gateway(request).read(
                access.binding,
                operation,
                resource=resource,
                params=query.model_dump(mode="json", exclude_none=True) if query else None,
            )
            return JSONResponse(data, headers=NO_CACHE)
        except GraphError as upstream_error:
            error = upstream_error
    error = error or GraphError(503, "graph_unavailable")
    raise HTTPException(error.status, detail={"code": error.code}, headers=NO_CACHE)


@router.get("/binding", response_model=BindingStatus)
async def binding_status(request: Request, access: Access) -> JSONResponse:
    result = BindingStatus(enabled=False, workspace_id=access.workspace_id, state="graph_unavailable")
    if access.error:
        result.state = access.error.code
    elif access.binding is not None and access.settings is not None:
        try:
            kb = await gateway(request).read(access.binding, Operation.KB)
        except GraphError as error:
            result.state = error.code
        else:
            result.enabled = True
            result.state = "available"
            result.knowledge_base = KB(id=kb["id"], name=kb["name"])
            result.access = "read"
            result.refresh_seconds = access.settings.refresh_seconds
            result.binding_generation = binding_generation(access.binding)
    return JSONResponse(result.model_dump(mode="json"), headers=NO_CACHE)


@router.get("/kb", response_model=KB)
async def kb(request: Request, access: Access) -> JSONResponse:
    return await graph_read(request, access, Operation.KB)


@router.get("/ontology", response_model=Ontology)
async def ontology(request: Request, access: Access) -> JSONResponse:
    return await graph_read(request, access, Operation.ONTOLOGY)


@router.get("/graph/overview", response_model=Overview)
async def overview(request: Request, access: Access, query: Annotated[OverviewQuery, Query()]) -> JSONResponse:
    return await graph_read(request, access, Operation.OVERVIEW, query=query)


@router.get("/graph/neighborhood", response_model=Neighborhood)
async def neighborhood(request: Request, access: Access, query: Annotated[NeighborhoodQuery, Query()]) -> JSONResponse:
    return await graph_read(request, access, Operation.NEIGHBORHOOD, query=query)


@router.get("/entities", response_model=EntitySearch)
async def entities(request: Request, access: Access, query: Annotated[EntitySearchQuery, Query()]) -> JSONResponse:
    return await graph_read(request, access, Operation.SEARCH, query=query)


@router.get("/entities/{entity_id}", response_model=EntityDetail)
async def entity(request: Request, access: Access, entity_id: UUID, query: Annotated[KnowledgeTime, Query()]) -> JSONResponse:
    return await graph_read(request, access, Operation.ENTITY, entity_id, query)


@router.get("/entities/{entity_id}/history", response_model=History)
async def history(request: Request, access: Access, entity_id: UUID, query: Annotated[HistoryQuery, Query()]) -> JSONResponse:
    return await graph_read(request, access, Operation.HISTORY, entity_id, query)


@router.get("/facts/{fact_id}/evidence", response_model=Evidence)
async def evidence(request: Request, access: Access, fact_id: UUID) -> JSONResponse:
    return await graph_read(request, access, Operation.EVIDENCE, fact_id)


@router.get("/derived/{derived_id}/proof", response_model=Proof)
async def derived(request: Request, access: Access, derived_id: UUID) -> JSONResponse:
    return await graph_read(request, access, Operation.DERIVED, derived_id)


@router.get("/violations/{violation_id}/proof", response_model=ViolationProof)
async def violation(request: Request, access: Access, violation_id: UUID) -> JSONResponse:
    return await graph_read(request, access, Operation.VIOLATION, violation_id)
