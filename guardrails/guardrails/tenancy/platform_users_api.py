"""Platform admin portal user management."""

from __future__ import annotations

from typing import Any, Dict, List, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from guardrails.tenancy.auth import AuthContext, authenticate_request, require_platform_admin
from guardrails.tenancy.portal_crypto import hash_password
from guardrails.tenancy.portal_security import client_ip, require_csrf_for_session, validate_origin
from guardrails.tenancy.store import UserRole, tenancy_store

router = APIRouter(prefix="/api/platform", tags=["platform-users"])


def _auth(request: Request) -> AuthContext:
    return authenticate_request(request)


class UserCreateBody(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=12, max_length=512)
    role: UserRole
    tenant_id: str
    must_change_password: bool = True


@router.get("/users")
def list_users(auth: AuthContext = Depends(_auth)) -> Dict[str, List[Dict[str, Any]]]:
    require_platform_admin(auth)
    users = tenancy_store.list_users()
    for u in users:
        u.pop("password_hash", None)
    return {"users": users}


@router.post("/users", status_code=201)
def create_user(body: UserCreateBody, request: Request, auth: AuthContext = Depends(_auth)) -> Dict[str, Any]:
    require_platform_admin(auth)
    if auth.auth_via == "session":
        validate_origin(request)
        require_csrf_for_session(request, auth.csrf_token)
    try:
        user = tenancy_store.create_user(
            email=body.email,
            tenant_id=body.tenant_id,
            role=body.role,
            password_hash=hash_password(body.password),
            must_change_password=body.must_change_password,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    user.pop("password_hash", None)
    return user


@router.post("/users/{user_id}/reset-2fa")
def reset_user_2fa(
    user_id: str, request: Request, auth: AuthContext = Depends(_auth)
) -> Dict[str, Any]:
    require_platform_admin(auth)
    if auth.auth_via == "session":
        validate_origin(request)
        require_csrf_for_session(request, auth.csrf_token)
    user = tenancy_store.get_user(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="user not found")
    tenancy_store.revoke_user_sessions(user_id)
    tenancy_store.clear_user_totp(user_id)
    tenancy_store.clear_recovery_codes(user_id)
    tenancy_store.set_user_mfa_enabled(user_id, False, enrolled_ms=None)
    admin = tenancy_store.get_user(auth.user_id) if auth.user_id else None
    actor = admin or {"email": auth.key_prefix, "tenant_id": auth.tenant_id, "role": auth.role}
    tenancy_store.audit_portal(
        actor=str(actor.get("email", auth.key_prefix)),
        tenant_id=user["tenant_id"],
        role=auth.role,
        action="mfa_reset",
        ip=client_ip(request),
    )
    return {"user_id": user_id, "mfa_enabled": False}