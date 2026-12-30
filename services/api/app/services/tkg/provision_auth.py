"""Private, process-local provisioner session. Only TKG authenticates tokens."""

import asyncio
import base64
import json
import os
import ssl
import time
from pathlib import Path
from uuid import UUID

import asyncpg
import httpx


class Failure(ValueError):
    """Only fixed diagnostic codes may be passed here."""


def category(exc):
    if isinstance(exc, Failure):
        return str(exc)
    if isinstance(exc, httpx.HTTPStatusError):
        return {401: "authentication_unavailable", 403: "authorization_denied"}.get(exc.response.status_code, "http_failure")
    if isinstance(exc, (asyncpg.InvalidAuthorizationSpecificationError, asyncpg.InsufficientPrivilegeError, asyncpg.UndefinedObjectError)):
        return "database_role"
    if isinstance(exc, asyncpg.PostgresError):
        return "database_failure"
    if isinstance(exc, OSError) and not isinstance(exc, TimeoutError):
        return "secret_access"
    if isinstance(exc, (httpx.HTTPError, TimeoutError)):
        cause = exc
        while cause:
            if isinstance(cause, ssl.SSLError):
                return "tls_failure"
            cause = cause.__cause__
        return "connectivity_failure"
    return "invalid_configuration_or_response"


def login_body(directory: Path):
    path = directory / "login.json"
    if (
        directory.is_symlink()
        or not directory.is_dir()
        or directory.stat().st_mode & 0o027
        or path.is_symlink()
        or not path.is_file()
        or path.stat().st_mode & 0o027
    ):
        raise Failure("secret_access")
    with path.open(encoding="utf8") as handle:
        raw = handle.read(8193)
    if len(raw) > 8192:
        raise Failure("invalid_configuration")
    data = json.loads(raw)
    if not isinstance(data, dict) or set(data) != {"email", "password"} or not all(isinstance(v, str) and v for v in data.values()):
        raise Failure("invalid_configuration")
    return data


def lifetime(token):
    # Scheduling hint only. Bearer verification below is mandatory.
    try:
        if not isinstance(token, str) or len(token) > 4096 or not token.isascii() or not token.isprintable() or " " in token:
            raise ValueError
        _, payload, _ = token.split(".")
        exp = json.loads(base64.urlsafe_b64decode(payload + "==="))["exp"]
        if type(exp) is not int:
            raise ValueError
        return min(exp - time.time(), 604800)
    except (ValueError, KeyError, TypeError, OverflowError):
        raise Failure("authentication_unavailable") from None


class Session:
    def __init__(self, directory, principal, workspace, send):
        self.directory, self.principal, self.workspace, self.send = directory, principal, workspace, send
        self.lock = asyncio.Lock()
        self.token = None
        self.refresh = self.retry = 0
        self.reason = "authentication_unavailable"

    async def verify(self, token):
        if lifetime(token) <= 0:
            raise Failure("authentication_expired")
        me = await self.send("GET", "/auth/me", None, token)
        if self.principal and me["id"] != str(self.principal):
            raise Failure("identity_mismatch")
        try:
            result = await self.send("GET", f"/workspaces/{self.workspace}", None, token)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in {403, 404}:
                raise Failure("workspace_denied") from None
            raise
        if result["workspace"]["id"] != str(self.workspace) or result["role"] not in ("admin", "owner"):
            raise Failure("workspace_denied")

    async def acquire(self):
        async with asyncio.timeout(15), self.lock:
            now = time.monotonic()
            if self.token and now < self.refresh and lifetime(self.token) > 300:
                return self.token
            if now < self.retry:
                raise Failure(self.reason)
            self.token = None
            try:
                result = await self.send("POST", "/auth/login", login_body(self.directory), None)
                if result["user"]["id"] != str(self.principal):
                    raise Failure("identity_mismatch")
                token = result["token"]
                await self.verify(token)
                ttl = lifetime(token)
                if ttl <= 300:
                    raise Failure("authentication_expired")
                self.refresh = now + ttl - 300
                self.token = token
                return token
            except Exception as exc:
                self.reason = category(exc)
                self.retry = time.monotonic() + 60
                raise


def configured_session(worker):
    mode = os.getenv("AISOC_TKG_PROVISION_AUTH_MODE", "static")
    principal = os.getenv("AISOC_TKG_PROVISION_USER_ID")
    if mode not in ("static", "login") or (mode == "login" and not principal):
        raise Failure("invalid_configuration")
    return Session(worker.key_file, UUID(principal) if principal else None, worker.workspace, worker.send)
