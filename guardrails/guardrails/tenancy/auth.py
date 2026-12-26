"""Request authentication and tenant checks."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Literal, Optional

from fastapi import HTTPException, Request

from guardrails.tenancy.portal_security import (
    IDLE_SESSION_MS,
    SESSION_COOKIE,
    hash_session_token,
)
from guardrails.tenancy.store import Role, SessionStage, tenancy_store

_UNAUTHORIZED = HTTPException(status_code=401, detail="missing or invalid API key")
_SESSION_UNAUTHORIZED = HTTPException(status_code=401, detail="session expired or invalid")


@dataclass(frozen=True)
class AuthContext:
    key_id: str
    role: Role
    tenant_id: Optional[str]
    key_prefix: str
    auth_via: Literal["api_key", "session"] = "api_key"
    user_id: Optional[str] = None
    email: Optional[str] = None
    session_stage: Optional[SessionStage] = None
    session_id: Optional[str] = None
    csrf_token: Optional[str] = None

    @property
    def rate_identity(self) -> str:
        if self.auth_via == "session" and self.user_id:
            return f"user:{self.user_id}"
        return f"key:{self.key_id}"

    def is_platform_admin(self) -> bool:
        return self.role == "platform_admin"

    def can_manage(self) -> bool:
        return self.role in ("platform_admin", "tenant_admin")

    def effective_tenant(self, explicit: Optional[str] = None) -> str:
        if self.is_platform_admin():
            if not explicit:
                raise HTTPException(
                    status_code=400, detail="tenant_id is required for platform_admin on this operation"
                )
            return explicit
        if not self.tenant_id:
            raise HTTPException(status_code=403, detail="no tenant associated with this API key")
        return self.tenant_id


def extract_raw_key(request: Request) -> Optional[str]:
    raw = request.headers.get("x-api-key", "").strip()
    if raw:
        return raw
    auth = request.headers.get("authorization", "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip() or None
    return None


def _auth_from_api_key(raw: str) -> AuthContext:
    row = tenancy_store.lookup_key(raw)
    if row is None or row.revoked:
        raise _UNAUTHORIZED
    tenancy_store.touch_key(row.id)
    return AuthContext(
        key_id=row.id,
        role=row.role,
        tenant_id=row.tenant_id,
        key_prefix=row.key_prefix,
        auth_via="api_key",
    )


def _load_session(request: Request, raw_token: str) -> AuthContext:
    now = int(time.time() * 1000)
    token_hash = hash_session_token(raw_token)
    sess = tenancy_store.get_session_by_token_hash(token_hash)
    if not sess or sess.get("revoked_ms"):
        raise _SESSION_UNAUTHORIZED
    if now >= int(sess["expires_ms"]):
        tenancy_store.revoke_session(sess["id"])
        raise _SESSION_UNAUTHORIZED
    if now - int(sess["last_seen_ms"]) > IDLE_SESSION_MS:
        tenancy_store.revoke_session(sess["id"])
        raise _SESSION_UNAUTHORIZED
    user = tenancy_store.get_user(sess["user_id"])
    if not user or user.get("disabled"):
        tenancy_store.revoke_session(sess["id"])
        raise _SESSION_UNAUTHORIZED
    stage = sess["stage"]  # type: ignore[assignment]
    tenancy_store.touch_session(sess["id"])
    return AuthContext(
        key_id=sess["id"],
        role=user["role"],  # type: ignore[arg-type]
        tenant_id=user["tenant_id"],
        key_prefix=user["email"][:8],
        auth_via="session",
        user_id=user["id"],
        email=user["email"],
        session_stage=stage,
        session_id=sess["id"],
        csrf_token=sess["csrf_token"],
    )


def authenticate_api_key_request(request: Request) -> AuthContext:
    raw = extract_raw_key(request)
    if not raw:
        raise _UNAUTHORIZED
    return _auth_from_api_key(raw)


def authenticate_request(request: Request) -> AuthContext:
    """Management and programmatic routes: API key if present, else portal session cookie."""
    raw = extract_raw_key(request)
    if raw:
        return _auth_from_api_key(raw)
    cookie = request.cookies.get(SESSION_COOKIE, "").strip()
    if cookie:
        return _load_session(request, cookie)
    raise _UNAUTHORIZED


def require_active_portal_session(auth: AuthContext) -> None:
    if auth.auth_via != "session":
        return
    if auth.session_stage != "active":
        raise HTTPException(status_code=401, detail="complete sign-in before accessing this resource")


def check_body_tenant(auth: AuthContext, body_tenant: object | None) -> None:
    if body_tenant is None or body_tenant == "":
        return
    if auth.is_platform_admin():
        return
    if not auth.tenant_id:
        return
    if str(body_tenant) != auth.tenant_id:
        raise HTTPException(status_code=403, detail="tenant_mismatch")


def require_manage_access(auth: AuthContext) -> None:
    if auth.role == "tenant_app":
        raise HTTPException(
            status_code=403,
            detail="Monitoring and management APIs are not available for tenant_app keys",
        )
    if auth.auth_via == "session":
        require_active_portal_session(auth)


def require_platform_admin(auth: AuthContext) -> None:
    require_active_portal_session(auth)
    if auth.role != "platform_admin":
        raise HTTPException(status_code=403, detail="platform_admin API key required")