"""Tenant management API alias (`/api/tenants`) — platform_admin only."""

from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, Request
from guardrails.tenancy.auth import AuthContext, authenticate_request, require_platform_admin
from guardrails.tenancy.platform_api import TenantIn
from guardrails.tenancy.portal_security import require_csrf_for_session, validate_origin
from typing import Optional

from pydantic import BaseModel, ConfigDict
from guardrails.tenancy.store import tenancy_store

router = APIRouter(prefix="/api/tenants", tags=["tenants"])


class TenantFeaturesBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    open_gateway: Optional[bool] = None


def put_tenant_features_handler(
    tenant_id: str,
    body: TenantFeaturesBody,
    request: Request,
    auth: AuthContext,
) -> Dict[str, Any]:
    require_platform_admin(auth)
    if auth.auth_via == "session":
        validate_origin(request)
        require_csrf_for_session(request, auth.csrf_token)
    try:
        tenancy_store.set_product_feature_overrides(tenant_id, open_gateway=body.open_gateway)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    from guardrails.product_features import products_payload

    tenancy_store.audit(
        tenant_id=tenant_id,
        key_prefix=auth.key_prefix,
        role=auth.role,
        action="feature_flags_updated",
        resource_type="product_features",
        resource_id=tenant_id,
    )
    return {"tenant_id": tenant_id, **products_payload(tenant_id)}


def _auth(request: Request) -> AuthContext:
    return authenticate_request(request)


@router.get("")
def list_tenants(auth: AuthContext = Depends(_auth)) -> Dict[str, List[Dict[str, Any]]]:
    require_platform_admin(auth)
    return {"tenants": tenancy_store.list_tenants()}


@router.post("", status_code=201)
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


@router.put("/{tenant_id}/features")
def put_tenant_features(
    tenant_id: str,
    body: TenantFeaturesBody,
    request: Request,
    auth: AuthContext = Depends(_auth),
) -> Dict[str, Any]:
    if tenancy_store.get_tenant(tenant_id) is None:
        raise HTTPException(status_code=404, detail="tenant not found")
    return put_tenant_features_handler(tenant_id, body, request, auth)


@router.post("/{tenant_id}/gateway-key/rotate", status_code=201)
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