from __future__ import annotations

import asyncio
import json

import httpx
import pytest
from app.services.tkg_evaluation.client import TkgClient, TkgConfig, TkgError

CFG = TkgConfig(
    base_url="http://tkg.test",
    email="analyst@example.test",
    password="secret",
    kb_id="kb-1",
)


def test_paths_between_uses_read_only_mcp_jsonrpc_contract():
    calls: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/auth/login":
            return httpx.Response(200, json={"token": "t"})
        calls.append({
            "path": request.url.path,
            "body": json.loads(request.content),
            "authorization": request.headers.get("authorization"),
        })
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "content": [{"type": "text", "text": "1 path"}],
                    "isError": False,
                    "structuredContent": {"hops": 2, "count": 1},
                },
            },
        )

    async def run():
        client = TkgClient(CFG, transport=httpx.MockTransport(handler))
        try:
            return await client.mcp_tool("paths_between", {"from": "host-a", "to": "user-a"})
        finally:
            await client.aclose()

    result = asyncio.run(run())
    assert result["structuredContent"]["hops"] == 2
    assert calls[0]["path"] == "/api/v1/kbs/kb-1/mcp"
    assert calls[0]["authorization"] == "Bearer t"
    assert calls[0]["body"]["method"] == "tools/call"
    assert calls[0]["body"]["params"]["name"] == "paths_between"


def test_mcp_uses_dedicated_pat_instead_of_rest_session_token():
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("authorization") or "")
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "result": {"content": [], "isError": False, "structuredContent": {"hops": 1}},
            },
        )

    cfg = TkgConfig(
        base_url="http://tkg.test",
        email="",
        password="",
        kb_id="kb-1",
        bearer_token="rest-session-token",
        mcp_token="mcp-personal-token",
    )

    async def run():
        async with TkgClient(cfg, transport=httpx.MockTransport(handler)) as client:
            return await client.mcp_tool("paths_between", {"from": "a", "to": "b"})

    asyncio.run(run())
    assert seen == ["Bearer mcp-personal-token"]


def test_mcp_client_rejects_non_allowlisted_tools_before_network():
    async def run():
        client = TkgClient(CFG, transport=httpx.MockTransport(lambda request: httpx.Response(500)))
        try:
            await client.mcp_tool("remember", {"sentence": "unsafe write"})
        finally:
            await client.aclose()

    with pytest.raises(TkgError) as exc:
        asyncio.run(run())
    assert exc.value.code == "tkg_mcp_tool_not_allowed"


def test_mcp_tool_surfaces_jsonrpc_failures():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/auth/login":
            return httpx.Response(200, json={"token": "t"})
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "error": {"message": "denied"}})

    async def run():
        client = TkgClient(CFG, transport=httpx.MockTransport(handler))
        try:
            await client.mcp_tool("paths_between", {"from": "a", "to": "b"})
        finally:
            await client.aclose()

    with pytest.raises(TkgError) as exc:
        asyncio.run(run())
    assert exc.value.code == "tkg_mcp_error"
