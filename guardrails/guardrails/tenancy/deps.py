"""FastAPI dependencies for tenancy."""

from __future__ import annotations

from typing import Optional

from fastapi import Depends, HTTPException, Query, Request

from guardrails.tenancy.auth import AuthContext, authenticate_request, require_manage_access
from guardrails.tenancy.store import tenancy_store


def auth_dep(request: Request) -> AuthContext:
    return authenticate_request(request)


def manage_auth(auth: AuthContext = Depends(auth_dep)) -> AuthContext:
    require_manage_access(auth)
    return auth


def scoped_tenant(
    auth: AuthContext = Depends(manage_auth),
    tenant_id: Optional[str] = Query(None, description="Target tenant (required for platform_admin)"),
) -> tuple[AuthContext, str]:
    if auth.is_platform_admin():
        tid = tenant_id or "default"
        if tenancy_store.get_tenant(tid) is None:
            raise HTTPException(status_code=404, detail="tenant not found")
        return auth, tid
    if not auth.tenant_id:
        raise HTTPException(status_code=403, detail="no tenant associated with this API key")
    if tenant_id and tenant_id != auth.tenant_id:
        raise HTTPException(status_code=404, detail="tenant not found")
    return auth, auth.tenant_id


def monitoring_scope(
    auth: AuthContext = Depends(manage_auth),
    tenant_id: Optional[str] = Query(None, description="Filtrar por tenant (opcional para platform_admin)"),
) -> tuple[AuthContext, Optional[str]]:
    if auth.is_platform_admin():
        return auth, tenant_id
    return auth, auth.tenant_id