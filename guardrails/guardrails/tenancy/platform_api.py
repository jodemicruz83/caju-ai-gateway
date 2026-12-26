"""Platform-admin tenant and API key management."""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from guardrails.tenancy.auth import AuthContext, authenticate_request, require_platform_admin
from guardrails.tenancy.portal_security import require_csrf_for_session, validate_origin
from guardrails.tenancy.store import Role, tenancy_store

router = APIRouter(prefix="/api/platform", tags=["platform"])


def _auth(request: Request) -> AuthContext:
    return authenticate_request(request)


class TenantIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)


class KeyIn(BaseModel):
    role: Literal["tenant_admin", "tenant_app"]


@router.get("/tenants")
def list_tenants(auth: AuthContext = Depends(_auth)) -> Dict[str, List[Dict[str, Any]]]:
    require_platform_admin(auth)
    return {"tenants": tenancy_store.list_tenants()}


@router.post("/tenants/{tenant_id}/gateway-key/rotate", status_code=201)
def rotate_gateway_key(
    tenant_id: str, request: Request, auth: AuthContext = Depends(_auth)
) -> Dict[str, Any]:
    require_platform_admin(auth)
    if auth.auth_via == "session":
        validate_origin(request)
        require_csrf_for_session(request, auth.csrf_token)
    if tenancy_store.get_tenant(tenant_id) is None:
        raise HTTPException(status_code=404, detail="tenant not found")
    try:
        rotated = tenancy_store.rotate_tenant_app_key(tenant_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    tenancy_store.audit(
        tenant_id=tenant_id,
        key_prefix=auth.key_prefix,
        role=auth.role,
        action="rotate_gateway_key",
        resource_type="api_key",
        resource_id=rotated["id"],
    )
    return {
        "id": rotated["id"],
        "tenant_id": tenant_id,
        "role": rotated["role"],
        "key_prefix": rotated["key_prefix"],
        "api_key": rotated["api_key"],
        "created_at": rotated["created_at"],
    }


@router.post("/tenants", status_code=201)
def create_tenant(body: TenantIn, request: Request, auth: AuthContext = Depends(_auth)) -> Dict[str, Any]:
    require_platform_admin(auth)
    if auth.auth_via == "session":
        validate_origin(request)
        require_csrf_for_session(request, auth.csrf_token)
    try:
        t = tenancy_store.create_tenant(body.name)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    tenancy_store.audit(
        tenant_id=t["id"],
        key_prefix=auth.key_prefix,
        role=auth.role,
        action="create",
        resource_type="tenant",
        resource_id=t["id"],
    )
    return t


@router.get("/tenants/{tenant_id}/keys")
def list_tenant_keys(tenant_id: str, auth: AuthContext = Depends(_auth)) -> Dict[str, Any]:
    require_platform_admin(auth)
    if tenancy_store.get_tenant(tenant_id) is None:
        raise HTTPException(status_code=404, detail="tenant not found")
    return {"keys": tenancy_store.list_keys(tenant_id)}


@router.post("/tenants/{tenant_id}/keys", status_code=201)
def issue_key(
    tenant_id: str, body: KeyIn, request: Request, auth: AuthContext = Depends(_auth)
) -> Dict[str, Any]:
    require_platform_admin(auth)
    if auth.auth_via == "session":
        validate_origin(request)
        require_csrf_for_session(request, auth.csrf_token)
    if tenancy_store.get_tenant(tenant_id) is None:
        raise HTTPException(status_code=404, detail="tenant not found")
    try:
        created = tenancy_store.create_api_key(tenant_id, body.role)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    tenancy_store.audit(
        tenant_id=tenant_id,
        key_prefix=auth.key_prefix,
        role=auth.role,
        action="issue_key",
        resource_type="api_key",
        resource_id=created["id"],
    )
    return created


@router.delete("/keys/{key_id}")
def revoke_key(key_id: str, request: Request, auth: AuthContext = Depends(_auth)) -> Dict[str, Any]:
    require_platform_admin(auth)
    if auth.auth_via == "session":
        validate_origin(request)
        require_csrf_for_session(request, auth.csrf_token)
    found, revoked_tenant = tenancy_store.revoke_key(key_id)
    if not found:
        raise HTTPException(status_code=404, detail="API key not found")
    tenancy_store.audit(
        tenant_id=revoked_tenant,
        key_prefix=auth.key_prefix,
        role=auth.role,
        action="revoke_key",
        resource_type="api_key",
        resource_id=key_id,
    )
    return {"revoked": key_id}


@router.get("/keys")
def list_all_keys(auth: AuthContext = Depends(_auth)) -> Dict[str, Any]:
    require_platform_admin(auth)
    return {"keys": tenancy_store.list_keys()}