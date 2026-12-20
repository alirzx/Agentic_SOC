"""Included routers must remain accessible with the locked instrumentation stack."""

from fastapi import APIRouter, FastAPI
import pytest
from httpx import ASGITransport, AsyncClient
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from app.core import telemetry


@pytest.mark.asyncio
async def test_lazy_router_spans(monkeypatch):
    import sys

    monkeypatch.setitem(sys.modules, "opentelemetry.instrumentation.httpx", None)

    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(telemetry, "setup_telemetry", lambda: provider)
    app = FastAPI()
    router = APIRouter()

    @router.get("/cases/{case}")
    async def detail(case: str):
        return {"case": case}

    app.include_router(router, prefix="/v1")
    telemetry.instrument_app(app)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        assert (await client.get("/v1/cases/fixture")).json() == {"case": "fixture"}
        assert (await client.get("/missing")).status_code == 404
    spans = exporter.get_finished_spans()
    assert any(s.attributes.get("http.route", "").endswith("/cases/{case}") for s in spans)
    assert all("fixture" not in s.name for s in spans)
