"""FastAPI dependency injection.

Authentication supports two credential types:
  1. JWT Bearer token   – issued by /auth/login
  2. API key Bearer     – prefixed with "aisoc_", validated against the api_keys table

API key auth carries explicit ``scopes``; JWT auth derives permissions from the
user's role via ``ROLE_PERMISSIONS``.

Multi-tenant Row-Level Security (RLS)
--------------------------------------
Use ``TenantDBSession`` (from ``app.db.rls``) instead of ``DBSession`` for
endpoints that must be tenant-isolated at the database level.  It sets the
Postgres session variable ``app.current_tenant_id`` before yielding, which
activates the RLS policies defined in ``migrations/002_rls.sql``.

    from app.db.rls import TenantDBSession

    @router.get("/cases")
    async def list_cases(db: TenantDBSession, user: AuthUser):
        ...
"""

import hmac
import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import Depends, Header, HTTPException, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dev_auth import (
    DEMO_TENANT_ID,
    DEMO_USER_EMAIL,
    DEMO_USER_ID,
    DEMO_USER_ROLE,
    is_dev_mode,
)
from app.core.config import settings, runbook_enabled as runbook_feature_enabled
from app.core.security import decode_token, has_permission, hash_api_key, session_is_expired
from app.db.database import get_db
from app.models.tenant import ApiKey, Tenant, User
from app.services.workspaces import user_has_membership

bearer_scheme = HTTPBearer(auto_error=False)

_API_KEY_PREFIX = "aisoc_"


class CurrentUser:
    """Resolved authenticated user context.

    ``scopes`` is only populated when authenticated via an API key; it
    holds the explicit permission strings granted to that key.  When ``None``
    the user's role-based permissions apply.

    ``tenant_id`` is the *active workspace* (tenant). When ``workspace_selected``
    is False the value is the user's home tenant and console data routes should
    redirect the client to the workspace picker.

    Permission resolution order:
      1. API-key scopes (explicit list)
      2. RBAC ``user_roles`` → ``role_permissions`` (database-backed)
      3. Static ``ROLE_PERMISSIONS`` fallback (legacy / bootstrap)
    """

    def __init__(
        self,
        user_id: uuid.UUID,
        tenant_id: uuid.UUID,
        role: str,
        email: str,
        scopes: list[str] | None = None,
        *,
        home_tenant_id: uuid.UUID | None = None,
        workspace_selected: bool = True,
    ) -> None:
        self.user_id = user_id
        self.tenant_id = tenant_id
        self.role = role
        self.email = email
        self.scopes = scopes  # None → role-based; list → API-key scoped
        self.home_tenant_id = home_tenant_id or tenant_id
        self.explicit_workspace = workspace_selected
        self.workspace_selected = workspace_selected

    def require_permission(self, permission: str) -> None:
        if self.scopes is not None:
            # API-key path: check explicit scopes list
            allowed = "*" in self.scopes or permission in self.scopes or f"{permission.split(':')[0]}:*" in self.scopes
            if not allowed:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"API key missing scope: {permission}",
                )
        else:
            # JWT / role path — static ROLE_PERMISSIONS fallback
            if not has_permission(self.role, permission):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Permission denied: {permission}",
                )

    async def has_permission_db(self, permission: str, db: AsyncSession) -> bool:
        """Check permission via RBAC tables (granular RBAC).

        Falls back to the static ROLE_PERMISSIONS map when the user has
        no rows in ``user_roles`` (e.g. fresh tenants not yet migrated).
        """
        if self.scopes is not None:
            return "*" in self.scopes or permission in self.scopes or f"{permission.split(':')[0]}:*" in self.scopes

        # Query RBAC tables
        from app.models.rbac import Permission as PermModel  # noqa: PLC0415
        from app.models.rbac import Role, RolePermission, UserRole

        result = await db.execute(
            select(PermModel.name)
            .join(RolePermission, RolePermission.permission_id == PermModel.id)
            .join(Role, Role.id == RolePermission.role_id)
            .join(UserRole, UserRole.role_id == Role.id)
            .where(UserRole.user_id == self.user_id, Role.tenant_id == self.tenant_id)
        )
        db_perms: list[str] = [row[0] for row in result.all()]

        if db_perms:
            return "*" in db_perms or permission in db_perms or f"{permission.split(':')[0]}:*" in db_perms

        # Fallback to static map
        return has_permission(self.role, permission)

    async def require_permission_db(self, permission: str, db: AsyncSession) -> None:
        """Async permission check (RBAC tables then static fallback)."""
        if not await self.has_permission_db(permission, db):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied: {permission}",
            )


async def _resolve_api_key(raw_key: str, db: AsyncSession) -> CurrentUser:
    """Look up and validate an aisoc_ API key; return its CurrentUser."""
    hashed = hash_api_key(raw_key)
    result = await db.execute(
        select(ApiKey).where(
            ApiKey.hashed_key == hashed,
            ApiKey.is_active == True,  # noqa: E712
        )
    )
    api_key: ApiKey | None = result.scalar_one_or_none()
    if api_key is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or revoked API key",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Check expiry
    if api_key.expires_at is not None and api_key.expires_at < datetime.now(UTC):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="API key has expired",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Update last_used_at in background (fire-and-forget style — don't await)
    await db.execute(update(ApiKey).where(ApiKey.id == api_key.id).values(last_used_at=datetime.now(UTC)))

    # Fetch the owning user for context (user_id may be NULL for service keys)
    role = "api_service"
    email = f"api-key:{api_key.key_prefix}"
    user_id = api_key.user_id or api_key.tenant_id  # fallback to tenant UUID

    if api_key.user_id is not None:
        user_res = await db.execute(
            select(User).where(User.id == api_key.user_id, User.is_active == True)  # noqa: E712
        )
        user = user_res.scalar_one_or_none()
        if user is not None:
            role = user.role
            email = user.email
            user_id = user.id

    return CurrentUser(
        user_id=user_id,
        tenant_id=api_key.tenant_id,
        role=role,
        email=email,
        scopes=api_key.scopes or [],
        home_tenant_id=api_key.tenant_id,
        workspace_selected=True,
    )


async def _resolve_active_tenant_hint(
    db: AsyncSession,
    x_tenant_id: str | None,
) -> uuid.UUID | None:
    if not x_tenant_id:
        return None
    try:
        tenant_id = uuid.UUID(str(x_tenant_id).strip())
    except (ValueError, TypeError, AttributeError):
        return None

    tenant = (
        await db.execute(
            select(Tenant).where(Tenant.id == tenant_id, Tenant.is_active == True)  # noqa: E712
        )
    ).scalar_one_or_none()
    return tenant.id if tenant is not None else None


async def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Security(bearer_scheme)],
    db: AsyncSession = Depends(get_db),
    x_tenant_id: Annotated[str | None, Header(alias="X-Tenant-Id")] = None,
) -> CurrentUser:
    """Resolve Bearer token to CurrentUser.

    Accepts both JWT tokens and aisoc_ API keys.

    JWT ``tenant_id`` is honoured only when ``workspace_selected`` is true and
    the user has a ``workspace_memberships`` row for that tenant. Otherwise the
    home tenant is used with ``workspace_selected=False``.

    In development mode an unauthenticated request resolves to a deterministic
    demo user (see ``app.api.v1.dev_auth``). Production requires a bearer token.
    """
    if credentials is None:
        if is_dev_mode():
            tenant_id = await _resolve_active_tenant_hint(db, x_tenant_id)
            if tenant_id is None:
                tenant_id = DEMO_TENANT_ID
            demo = CurrentUser(
                user_id=DEMO_USER_ID,
                tenant_id=tenant_id,
                role=DEMO_USER_ROLE,
                email=DEMO_USER_EMAIL,
                home_tenant_id=tenant_id,
                workspace_selected=True,
            )
            demo.explicit_workspace = True
            return demo
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = credentials.credentials

    internal_token = str(getattr(settings, "AISOC_INTERNAL_TOKEN", "") or "").strip()
    if internal_token and hmac.compare_digest(token, internal_token):
        tenant_id = await _resolve_active_tenant_hint(db, x_tenant_id)
        if tenant_id is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="X-Tenant-Id is missing or is not an active tenant",
            )
        return CurrentUser(
            user_id=tenant_id,
            tenant_id=tenant_id,
            role="api_service",
            email="service:correlation",
            scopes=["cases:write:correlation"],
            home_tenant_id=tenant_id,
            workspace_selected=True,
        )

    # --- API key path ---
    if token.startswith(_API_KEY_PREFIX):
        return await _resolve_api_key(token, db)

    # --- JWT path ---
    try:
        payload = decode_token(token)
        user_id: str = payload.get("sub")  # type: ignore[assignment]
        token_type: str = payload.get("type", "access")
        if user_id is None or token_type != "access":
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
        if session_is_expired(payload):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session expired. Sign in again.",
            )
    except JWTError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
        ) from e

    result = await db.execute(
        select(User).where(User.id == uuid.UUID(user_id), User.is_active == True)  # noqa: E712
    )
    user = result.scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")

    claim_selected = bool(payload.get("workspace_selected"))
    claim_tenant_raw = payload.get("tenant_id")
    active_tenant = user.tenant_id
    workspace_selected = False
    if claim_selected and claim_tenant_raw:
        try:
            claimed = uuid.UUID(str(claim_tenant_raw))
        except (TypeError, ValueError):
            claimed = None
        if claimed is not None and await user_has_membership(
            db, user_id=user.id, tenant_id=claimed
        ):
            active_tenant = claimed
            workspace_selected = True

    return CurrentUser(
        user_id=user.id,
        tenant_id=active_tenant,
        role=user.role,
        email=user.email,
        home_tenant_id=user.tenant_id,
        workspace_selected=workspace_selected,
    )


async def get_current_active_user(
    current_user: Annotated[CurrentUser, Depends(get_current_user)],
) -> CurrentUser:
    return current_user


def require_permission(permission: str):
    """Factory for permission-checking dependencies."""

    async def _check(current_user: Annotated[CurrentUser, Depends(get_current_user)]) -> CurrentUser:
        current_user.require_permission(permission)
        return current_user

    return _check


#: Scopes accepted by the correlation-to-case writer. The dedicated
#: ``cases:write:correlation`` scope lets an operator provision the correlation
#: engine with a key that cannot create arbitrary cases through ``POST /cases``;
#: ``cases:write`` is honoured for existing service keys and human tokens.
CORRELATION_WRITE_SCOPES: tuple[str, ...] = ("cases:write:correlation", "cases:write", "cases:*", "*")


def require_correlation_writer():
    """Dependency for ``POST /cases/from-correlation``.

    API keys must carry ``cases:write:correlation`` (or the broader
    ``cases:write``); JWT users are checked against the normal ``cases:write``
    role permission so an analyst cannot be locked out of a service-only path.
    """

    async def _check(current_user: Annotated[CurrentUser, Depends(get_current_user)]) -> CurrentUser:
        if current_user.scopes is not None:
            if not any(scope in current_user.scopes for scope in CORRELATION_WRITE_SCOPES):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="API key missing scope: cases:write:correlation",
                )
            return current_user
        current_user.require_permission("cases:write")
        return current_user

    return _check


def require_runbook_enabled() -> None:
    """Dependency: 404 every Runbook route while the feature flag is off.

    404 rather than 403 because a disabled feature does not exist for this
    deployment — the same answer the router gives for a path that was never
    registered. The flag resolves from ``AISOC_RUNBOOK_ENABLED`` and defaults
    to ON only in development-family environments (see
    ``app.core.config.runbook_enabled``).
    """
    if not runbook_feature_enabled():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Runbook is not enabled on this deployment",
        )


# Type aliases
DBSession = Annotated[AsyncSession, Depends(get_db)]
AuthUser = Annotated[CurrentUser, Depends(get_current_user)]


# Re-export TenantDBSession for convenience so endpoints can import from one place
# Actual implementation lives in app.db.rls to avoid circular imports.
def _get_tenant_db_session() -> "Annotated[AsyncSession, ...]":  # pragma: no cover
    from app.db.rls import TenantDBSession as _T  # noqa: PLC0415

    return _T  # type: ignore[return-value]
