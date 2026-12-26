"""Product-level feature flag for the open-source Caju AI Gateway (open_gateway scope)."""

from __future__ import annotations

import os
from typing import Any, Dict, Literal, Optional, TypedDict

from fastapi import HTTPException

from guardrails.tenancy.auth import AuthContext

ProductMode = Literal["open_gateway_only", "none"]

PRODUCT_KEYS = ("open_gateway",)


class EffectiveProducts(TypedDict):
    open_gateway: bool
    mode: ProductMode


def _env_bool(name: str, default: bool = True) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw in ("1", "true", "yes", "on")


def global_defaults() -> Dict[str, bool]:
    return {
        "open_gateway": _env_bool("CAJU_FEATURE_OPEN_GATEWAY", True),
    }


def active_product_set(flags: Dict[str, bool]) -> list[str]:
    return [key for key in PRODUCT_KEYS if flags.get(key)]


def compute_mode(flags: Dict[str, bool]) -> ProductMode:
    return "open_gateway_only" if flags.get("open_gateway") else "none"


def validate_boot() -> None:
    if not global_defaults()["open_gateway"]:
        raise RuntimeError(
            "Invalid product configuration: CAJU_FEATURE_OPEN_GATEWAY must be enabled."
        )


def effective_for_tenant(tenant_id: str) -> EffectiveProducts:
    from guardrails.tenancy.store import tenancy_store

    base = global_defaults()
    override = tenancy_store.get_product_feature_overrides(tenant_id)
    merged = dict(base)
    if override and override.get("open_gateway") is not None:
        merged["open_gateway"] = bool(override["open_gateway"])
    return EffectiveProducts(
        open_gateway=merged["open_gateway"],
        mode=compute_mode(merged),
    )


def products_payload(tenant_id: str) -> Dict[str, Any]:
    eff = effective_for_tenant(tenant_id)
    flags = {"open_gateway": eff["open_gateway"]}
    return {
        **flags,
        "mode": eff["mode"],
        "product_set": active_product_set(flags),
    }


def feature_disabled_exception(feature: str) -> HTTPException:
    return HTTPException(
        status_code=403,
        detail={"detail": "feature_disabled", "feature": feature},
    )


def require_product(feature: str, tenant_id: str) -> None:
    eff = effective_for_tenant(tenant_id)
    if not eff.get(feature):  # type: ignore[literal-required]
        raise feature_disabled_exception(feature)


def require_product_auth(feature: str, auth: AuthContext, tenant_id: Optional[str] = None) -> str:
    tid = tenant_id or auth.tenant_id or "default"
    if auth.is_platform_admin() and tenant_id:
        tid = tenant_id
    elif auth.is_platform_admin() and not auth.tenant_id:
        tid = tenant_id or "default"
    elif not auth.tenant_id:
        raise HTTPException(status_code=403, detail="no tenant associated with this API key")
    require_product(feature, tid)
    return tid


def open_gateway_env_required() -> bool:
    return global_defaults()["open_gateway"]
