import asyncio
import base64
import json
import os
import ssl
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from app.services.tkg import provision_auth as auth
from app.services.tkg.provision import Provisioner, preflight, publish


def jwt(exp):
    return "fixture." + base64.urlsafe_b64encode(json.dumps({"exp": exp}).encode()).decode() + ".test"


@pytest.fixture
def setup(tmp_path, monkeypatch):
    user, workspace = str(uuid4()), uuid4()
    monkeypatch.setenv("AISOC_TKG_PROVISION_AUTH_MODE", "login")
    monkeypatch.setenv("AISOC_TKG_PROVISION_USER_ID", user)
    settings = {"now": 1000, "role": "owner", "user": user, "status": 200, "login": 200}
    monkeypatch.setattr(auth.time, "time", lambda: settings["now"])
    key = tmp_path / "private"
    key.mkdir(mode=0o700)
    login = key / "login.json"
    login.write_text(json.dumps({"email": "fixture@example.invalid", "password": "fixture only"}))
    login.chmod(0o600)
    calls = []

    def remote(req):
        calls.append(req.url.path.split("/")[-1])
        assert "cookie" not in req.headers
        if calls[-1] == "login":
            assert "authorization" not in req.headers
            return httpx.Response(
                settings["login"],
                headers={"Set-Cookie": "session=fixture; Path=/"},
                json={"user": {"id": user}, "token": jwt(settings["now"] + 600)},
            )
        if calls[-1] == "me":
            return httpx.Response(200, json={"id": settings["user"]})
        if calls[-1] == str(workspace):
            return httpx.Response(200, json={"workspace": {"id": str(workspace)}, "role": settings["role"]})
        return httpx.Response(settings["status"], json={})

    client = httpx.AsyncClient(base_url="https://fixture.invalid", transport=httpx.MockTransport(remote))
    return Provisioner(client, workspace, key, tmp_path), settings, calls


@pytest.mark.asyncio
async def test_singleflight_expiry_and_failed_refresh(setup, caplog):
    p, opts, calls = setup
    async with p.http:
        await asyncio.gather(*(p.request("GET", "/check") for _ in range(8)))
        assert calls.count("login") == 1
        opts["now"] += 301
        await p.request("GET", "/check")
        assert calls.count("login") == 2
        opts.update(now=1700, login=401)
        with pytest.raises(httpx.HTTPStatusError):
            await p.request("PUT", "/write")
        with pytest.raises(auth.Failure, match="authentication_unavailable"):
            await p.request("PUT", "/write")
        assert "write" not in calls and calls.count("login") == 3
        assert "fixture only" not in caplog.text and jwt(1000 + 600) not in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change,code",
    [
        ({"user": "wrong"}, "identity_mismatch"),
        ({"role": "viewer"}, "workspace_denied"),
        ({"status": 401}, "authentication_unavailable"),
        ({"status": 403}, "authorization_denied"),
    ],
)
async def test_denial(setup, change, code):
    p, opts, calls = setup
    opts.update(change)
    async with p.http:
        with pytest.raises((httpx.HTTPStatusError, auth.Failure)) as caught:
            await p.request("PUT", "/write")
        assert auth.category(caught.value) == code
        assert calls.count("write") == int("status" in change)
        assert bool(p.session.token) == (opts["status"] == 403)


@pytest.mark.asyncio
async def test_read_only_probe(setup):
    p, opts, calls = setup
    conn = AsyncMock()
    conn.fetch.return_value = []
    for role in ("reader", "diagnostics", "ingest"):
        (p.secrets / role).mkdir(mode=0o750)
    async with p.http:
        with pytest.raises(auth.Failure, match="authentication_unavailable"):
            await preflight(conn, p)
        publish(p.key_file / "probe.jwt", jwt(900))
        with pytest.raises(auth.Failure, match="expired"):
            await preflight(conn, p)
        publish(p.key_file / "probe.jwt", jwt(1500))
        await preflight(conn, p)
        assert calls == ["me", str(p.workspace)]
        conn.execute.assert_not_called()
        conn.fetch.return_value = [{"state": "conflict", "count": 1}]
        with pytest.raises(auth.Failure, match="ownership_conflict"):
            await preflight(conn, p)


@pytest.mark.asyncio
async def test_secret_permissions_and_interrupted_publish(setup, monkeypatch):
    p, _, calls = setup
    async with p.http:
        (p.key_file / "login.json").chmod(0o644)
        with pytest.raises(auth.Failure, match="secret_access"):
            await p.session.acquire()
        path = p.key_file / "token"
        publish(path, "old")

        def deny(*args, **kwargs):
            raise PermissionError

        monkeypatch.setattr(os, "replace", deny)
        with pytest.raises(PermissionError):
            publish(path, "new")
        assert path.read_text() == "old" and len(list(path.parent.iterdir())) == 2
        monkeypatch.setattr(type(path), "open", deny)
        with pytest.raises(PermissionError):
            await p.reader(uuid4(), uuid4(), uuid4())
        assert not calls


def test_tls_classification():
    exc = httpx.ConnectError("fixture")
    exc.__cause__ = ssl.SSLCertVerificationError()
    assert auth.category(exc) == "tls_failure"
    assert auth.category(httpx.ConnectError("fixture")) == "connectivity_failure"


@pytest.mark.asyncio
async def test_invalid_local_pat_and_unsafe_mount_fail_closed(setup):
    p, _, calls = setup
    tenant, kb = uuid4(), uuid4()
    path = p.secret("reader", tenant, kb)
    publish(path, "old")
    path.write_text("invalid token")
    async with p.http:
        with pytest.raises(auth.Failure, match="invalid_credential"):
            await p.reader(tenant, kb, kb)
        (p.secrets / "reader").chmod(0o777)
        conn = AsyncMock()
        conn.fetch.return_value = []
        with pytest.raises(auth.Failure, match="secret_access"):
            await preflight(conn, p)
        assert not calls
