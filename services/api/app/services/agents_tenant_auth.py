"""Credential-safe tenant authentication for API-to-Agents requests."""

from __future__ import annotations

import hashlib
import hmac
import os
import uuid

TENANT_SIGNING_KEY_ENV = "AISOC_AGENTS_TENANT_SIGNING_KEY"
TENANT_HEADER = "X-Tenant-Id"
TENANT_SIGNATURE_HEADER = "X-AiSOC-Tenant-Signature"
_SIGNATURE_VERSION = b"aisoc-agents-tenant-v1"


class AgentsTenantAuthError(RuntimeError):
    """Safe configuration error that never includes signing-key material."""


def signed_tenant_headers(tenant_id: str | uuid.UUID) -> dict[str, str]:
    """Return the headers Agents validates for one authenticated API tenant."""
    try:
        tenant = str(uuid.UUID(str(tenant_id)))
    except (ValueError, TypeError, AttributeError) as exc:
        raise AgentsTenantAuthError("invalid_agents_tenant") from exc

    secret = os.getenv(TENANT_SIGNING_KEY_ENV, "").encode("utf-8")
    if len(secret) < 32:
        raise AgentsTenantAuthError("agents_tenant_signing_key_not_configured")
    payload = _SIGNATURE_VERSION + b"\x00" + tenant.encode("utf-8")
    signature = hmac.new(secret, payload, hashlib.sha256).hexdigest()
    return {
        TENANT_HEADER: tenant,
        TENANT_SIGNATURE_HEADER: signature,
    }


def tkg_grant(tenant_id: uuid.UUID, resource_id: uuid.UUID, *, case: bool = False) -> str:
    key = os.getenv(TENANT_SIGNING_KEY_ENV, "").encode()
    if len(key) < 32:
        raise AgentsTenantAuthError("agents_tenant_signing_key_not_configured")
    purpose = "tkg-case-v1" if case else "tkg-read-v1"
    return hmac.digest(key, f"{purpose}/{tenant_id}/{resource_id}".encode(), "sha256").hex()


__all__ = ["AgentsTenantAuthError", "signed_tenant_headers"]


def investigation_approval(user, kind, subject, nonce=None, immediate=False):
    """Short-lived delegation for a workspace user already authorized by the endpoint."""
    import json
    import time

    from fastapi import HTTPException

    if os.getenv("AISOC_INVESTIGATION_COORDINATOR_ENABLED", "").strip().lower() not in ("1", "true", "on", "yes"):
        return {}
    try:
        scopes = {uuid.UUID(k): v for k, v in json.loads(os.getenv("AISOC_INVESTIGATION_WORKSPACES") or "{}").items()}
        mode = scopes.get(uuid.UUID(str(user.tenant_id)))
    except (ValueError, TypeError, AttributeError) as exc:
        raise HTTPException(503, "Invalid investigation policy") from exc
    if mode is None or (mode == "drain" and kind != "cancel"):
        return {}
    if mode not in ("coordinate", "gate", "reassess", "drain"):
        raise HTTPException(503, "Invalid investigation policy")
    if not user.explicit_workspace or user.scopes is not None:
        raise HTTPException(403, "Select an authenticated user workspace")
    key = os.environ.get(TENANT_SIGNING_KEY_ENV, "").encode()
    if len(key) < 32:
        raise HTTPException(503, "Agents tenant authentication is not configured")
    mode = "immediate" if immediate else "wait"
    approval = f"{user.user_id}/{nonce or uuid.uuid4()}/{mode}/{int(time.time())}"
    message = f"investigation-v1/{user.tenant_id}/{kind}/{subject}/{approval}"
    signature = hmac.digest(key, message.encode(), "sha256").hex()
    return {"X-Investigation-Approval": approval + "/" + signature}
