"""Read-only, tenant-scoped transport for the SOC Graph Explorer."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Sequence
from enum import Enum
from http.cookiejar import CookieJar, DefaultCookiePolicy
from time import monotonic
from typing import Any
from uuid import UUID, uuid4

import httpx
import structlog
from pydantic import BaseModel, ConfigDict

from .binding import Binding, BindingError, tls_context

logger = structlog.get_logger(__name__)
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
RETRYABLE = {502, 503, 504}


class GraphError(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status = status
        self.code = code


def select_graph_binding(bindings: Sequence[tuple[Binding, bool]], selected: UUID | None) -> Binding:
    """Deployment selection is authoritative. Disabled selections cannot fall back."""
    if selected is not None:
        bindings = [(binding, enabled) for binding, enabled in bindings if binding.id == selected]
        if not bindings:
            raise GraphError(503, "binding_selection_invalid")
    if not bindings:
        raise GraphError(404, "binding_not_configured")
    active = [binding for binding, enabled in bindings if enabled]
    if not active:
        raise GraphError(403, "binding_disabled")
    if len({(binding.instance, binding.kb_id) for binding in active}) != 1:
        raise GraphError(409, "binding_ambiguous")
    return min(active, key=lambda binding: binding.id)


class UpstreamShape(BaseModel):
    # Extra fields belong to the versioned TKG response and pass through.
    model_config = ConfigDict(extra="allow")


class KB(UpstreamShape):
    id: UUID
    name: str


class GraphNode(UpstreamShape):
    id: UUID
    name: str
    degree: int
    color: str
    shape: str
    type_key: str | None
    type_label: str | None
    disambiguator: str | None = None


class GraphEdge(UpstreamShape):
    id: UUID
    source: UUID
    target: UUID
    predicate: str | None
    label: str | None
    blocked: bool = False
    contested: bool = False
    derived: bool = False
    inferred: bool = False
    holds_from: str | None = None
    holds_to: str | None = None


class Neighborhood(UpstreamShape):
    nodes: list[GraphNode]
    edges: list[GraphEdge]


class Overview(Neighborhood):
    total_nodes: int
    total_edges: int


class EntitySearch(UpstreamShape):
    entities: list[GraphNode]
    total: int


class EntityDetail(UpstreamShape):
    entity: GraphNode
    facts: list[dict[str, Any]]
    names: list[dict[str, Any]]
    derived: list[dict[str, Any]]
    blocked: list[dict[str, Any]]
    same_name: list[dict[str, Any]]


class History(UpstreamShape):
    events: list[dict[str, Any]]
    total: int


class Ontology(UpstreamShape):
    entity_types: list[dict[str, Any]]
    relation_types: list[dict[str, Any]]


class Evidence(UpstreamShape):
    evidence: list[dict[str, Any]]


class Proof(UpstreamShape):
    proof: dict[str, Any] | None


class ViolationProof(UpstreamShape):
    steps: list[dict[str, Any]] | None


class Operation(Enum):
    KB = ("", KB)
    ONTOLOGY = ("/ontology", Ontology)
    OVERVIEW = ("/graph/overview", Overview)
    NEIGHBORHOOD = ("/graph/neighborhood", Neighborhood)
    SEARCH = ("/entities", EntitySearch)
    ENTITY = ("/entities/{resource}", EntityDetail)
    HISTORY = ("/entities/{resource}/history", History)
    EVIDENCE = ("/facts/{resource}/evidence", Evidence)
    DERIVED = ("/derived/{resource}/proof", Proof)
    VIOLATION = ("/violations/{resource}/proof", ViolationProof)


class RejectUpstreamCookies(DefaultCookiePolicy):
    # A pooled TKG transport must never carry a session between bindings.
    def set_ok(self, cookie, request) -> bool:
        return False

    def return_ok(self, cookie, request) -> bool:
        return False


class GraphGateway:
    def __init__(self, client: httpx.AsyncClient | None = None):
        self._client = client
        if client is not None:
            client.cookies.jar.set_policy(RejectUpstreamCookies())
        self._slots = asyncio.Semaphore(8)

    def _transport(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                verify=tls_context(),
                follow_redirects=False,
                trust_env=False,
                cookies=CookieJar(policy=RejectUpstreamCookies()),
                limits=httpx.Limits(max_connections=8, max_keepalive_connections=8),
                timeout=httpx.Timeout(5.0, connect=2.0, pool=2.0),
            )
        return self._client

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()

    async def read(
        self,
        binding: Binding,
        operation: Operation,
        *,
        resource: UUID | None = None,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        started = monotonic()
        request_id = str(uuid4())
        code = "ok"
        try:
            origin = binding.origin()
            token = binding.credential("reader")
            path, schema = operation.value
            url = f"{origin}/api/v1/kbs/{binding.kb_id}" + path.format(resource=resource)
            try:
                async with asyncio.timeout(2):
                    await self._slots.acquire()
            except TimeoutError:
                raise GraphError(429, "graph_busy") from None
            try:
                async with asyncio.timeout(12):
                    data = await self._read(url, token, request_id, params)
            finally:
                self._slots.release()
            validated = schema.model_validate(data)
            if operation is Operation.KB and validated.id != binding.kb_id:
                raise GraphError(502, "upstream_scope_mismatch")
            if operation is Operation.ENTITY and validated.entity.id != resource:
                raise GraphError(502, "upstream_scope_mismatch")
            return data
        except BindingError as error:
            code = "reader_unavailable" if str(error).startswith("binding_credential") else "binding_configuration_invalid"
            raise GraphError(503, code) from None
        except (TimeoutError, httpx.TimeoutException):
            code = "upstream_timeout"
            raise GraphError(504, code) from None
        except (httpx.RequestError, OSError):
            code = "upstream_unavailable"
            raise GraphError(502, code) from None
        except ValueError:
            code = "upstream_contract_invalid"
            raise GraphError(502, code) from None
        except GraphError as error:
            code = error.code
            raise
        except asyncio.CancelledError:
            code = "cancelled"
            raise
        finally:
            logger.info(
                "tkg_graph_read",
                operation=operation.name.lower(),
                request_id=request_id,
                workspace_id=str(binding.tenant_id),
                outcome=code,
                duration_ms=round((monotonic() - started) * 1000),
            )

    async def _read(self, url: str, token: str, request_id: str, params: dict[str, Any] | None) -> dict[str, Any]:
        client = self._transport()
        headers = {"Authorization": f"Bearer {token}", "X-Request-Id": request_id, "Accept": "application/json"}
        for attempt in range(2):
            try:
                async with client.stream("GET", url, headers=headers, params=params, follow_redirects=False) as response:
                    status = response.status_code
                    if status == 200:
                        body = bytearray()
                        async for chunk in response.aiter_bytes(chunk_size=64 * 1024):
                            if len(body) + len(chunk) > MAX_RESPONSE_BYTES:
                                raise GraphError(502, "upstream_response_limit")
                            body.extend(chunk)
                        return json.loads(body)
                    if status not in RETRYABLE or attempt == 1:
                        raise self._status_error(status)
            except (httpx.TransportError, httpx.DecodingError):
                if attempt == 1:
                    raise
            await asyncio.sleep(0.15)
        raise GraphError(502, "upstream_unavailable")

    @staticmethod
    def _status_error(status: int) -> GraphError:
        if status in {401, 403}:
            return GraphError(503, "reader_rejected")
        if status in {400, 422}:
            return GraphError(422, "invalid_graph_query")
        if status == 404:
            return GraphError(404, "graph_resource_missing")
        if status == 429:
            return GraphError(429, "upstream_rate_limited")
        if status == 504:
            return GraphError(504, "upstream_timeout")
        return GraphError(502, "upstream_unavailable")
