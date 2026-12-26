"""Current session (tenant name, role) for the management UI."""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Depends, Request

from guardrails.tenancy.auth import AuthContext, authenticate_request, require_manage_access
from guardrails.tenancy.store import tenancy_store

router = APIRouter(prefix="/api", tags=["session"])


def _auth(request: Request) -> AuthContext:
    return authenticate_request(request)


@router.get("/session")
def session(auth: AuthContext = Depends(_auth)) -> Dict[str, Any]:
    require_manage_access(auth)
    tenant_name = None
    if auth.tenant_id:
        t = tenancy_store.get_tenant(auth.tenant_id)
        tenant_name = t["name"] if t else auth.tenant_id
    return {
        "role": auth.role,
        "tenant_id": auth.tenant_id,
        "tenant_name": tenant_name,
        "key_prefix": auth.key_prefix,
        "email": auth.email,
    }