"""Tenant toggles for platform-managed NeMo and Guardrails AI."""

from __future__ import annotations

from typing import Any, Dict, Literal, Optional

from fastapi import HTTPException
from pydantic import BaseModel, Field

from guardrails.managed.engine_status import _http_reachable
from guardrails.managed.platform_services import (
    GUARDRAILS_AI_PLATFORM_CONFIG,
    GUARDRAILS_AI_PLATFORM_GUARDRAIL_NAME,
    NEMO_PLATFORM_CONFIG,
    NEMO_PLATFORM_GUARDRAIL_NAME,
    find_platform_managed_guardrail,
    resolve_guardrails_ai_endpoint,
    resolve_nemo_endpoint,
)
from guardrails.managed.store import guardrail_store
from guardrails.tenancy.provisioning import provision_tenant_assets

PlatformProvider = Literal["nemo_guardrails", "guardrails_ai"]

_PLATFORM_META: Dict[str, Dict[str, Any]] = {
    "nemo_guardrails": {
        "name": NEMO_PLATFORM_GUARDRAIL_NAME,
        "default_config": NEMO_PLATFORM_CONFIG,
        "resolve": resolve_nemo_endpoint,
    },
    "guardrails_ai": {
        "name": GUARDRAILS_AI_PLATFORM_GUARDRAIL_NAME,
        "default_config": GUARDRAILS_AI_PLATFORM_CONFIG,
        "resolve": resolve_guardrails_ai_endpoint,
    },
}


class PlatformManagedUpdate(BaseModel):
    enabled: bool
    endpoint_url: Optional[str] = Field(default=None, max_length=512)


def _ensure_platform_row(tenant_id: str, provider: PlatformProvider) -> Dict[str, Any]:
    row = find_platform_managed_guardrail(tenant_id, provider)
    if row:
        return row
    provision_tenant_assets(tenant_id, issue_app_key=False)
    row = find_platform_managed_guardrail(tenant_id, provider)
    if row:
        return row
    meta = _PLATFORM_META[provider]
    return guardrail_store.create(
        tenant_id,
        meta["name"],
        provider,
        "logging_only",
        False,
        dict(meta["default_config"]),
    )


def platform_managed_state(tenant_id: str, provider: PlatformProvider) -> Dict[str, Any]:
    if provider not in _PLATFORM_META:
        raise HTTPException(status_code=404, detail="unknown platform provider")
    g = _ensure_platform_row(tenant_id, provider)
    cfg = g["config"]
    resolve = _PLATFORM_META[provider]["resolve"]
    resolved = resolve(cfg)
    enabled = cfg.get("enabled", True) is not False
    deployed = enabled and _http_reachable(resolved)
    return {
        "provider": provider,
        "guardrail_id": g["id"],
        "name": g["name"],
        "platform_managed": True,
        "enabled": enabled,
        "endpoint_url_override": str(cfg.get("endpoint_url") or "").strip(),
        "resolved_endpoint_url": resolved,
        "connection_badge": "Connected" if deployed else "Not Deployed",
        "deployed": deployed,
    }


def update_platform_managed(
    tenant_id: str,
    provider: PlatformProvider,
    body: PlatformManagedUpdate,
) -> Dict[str, Any]:
    g = _ensure_platform_row(tenant_id, provider)
    cfg = dict(g["config"])
    cfg["platform_managed"] = True
    cfg["enabled"] = body.enabled
    if body.endpoint_url is not None:
        cfg["endpoint_url"] = body.endpoint_url.strip()
    updated = guardrail_store.update(
        tenant_id,
        g["id"],
        g["name"],
        g["provider"],
        g["mode"],
        g["always_on"],
        cfg,
    )
    return {"guardrail": updated, **platform_managed_state(tenant_id, provider)}