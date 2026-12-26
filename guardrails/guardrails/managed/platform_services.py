"""Platform-managed NeMo and Guardrails AI service URLs (env-driven, no UI URLs required)."""

from __future__ import annotations

import os
from typing import Any, Dict, Optional

NEMO_PLATFORM_GUARDRAIL_NAME = "NVIDIA NeMo (Platform Managed)"
GUARDRAILS_AI_PLATFORM_GUARDRAIL_NAME = "Guardrails AI (Platform Managed)"

NEMO_PLATFORM_CONFIG: Dict[str, Any] = {
    "endpoint_url": "",
    "platform_managed": True,
    "enabled": True,
    "api_mode": "checks_api",
    "config_id": "platform-managed",
    "rails": [],
    "timeout_ms": 3000,
    "fail_mode": "open",
}

GUARDRAILS_AI_PLATFORM_CONFIG: Dict[str, Any] = {
    "endpoint_url": "",
    "platform_managed": True,
    "enabled": True,
    "guard_name": "platform-managed",
    "endpoint_mode": "validate",
    "validators": [],
    "on_fail": "exception",
    "timeout_ms": 3000,
    "fail_mode": "open",
}


def default_nemo_url() -> str:
    explicit = os.environ.get("NEMO_GUARDRAILS_URL", "").strip()
    return explicit or "http://nemo-guardrails:8000"


def default_guardrails_ai_url() -> str:
    explicit = os.environ.get("GUARDRAILS_AI_URL", "").strip()
    return explicit or "http://guardrails-api:8000"


def resolve_nemo_endpoint(cfg: Dict[str, Any]) -> str:
    custom = str(cfg.get("endpoint_url") or "").strip()
    if custom:
        return custom.rstrip("/")
    return default_nemo_url().rstrip("/")


def resolve_guardrails_ai_endpoint(cfg: Dict[str, Any]) -> str:
    custom = str(cfg.get("endpoint_url") or "").strip()
    if custom:
        return custom.rstrip("/")
    return default_guardrails_ai_url().rstrip("/")


def materialize_nemo_config(cfg: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(cfg)
    out["endpoint_url"] = resolve_nemo_endpoint(cfg)
    return out


def materialize_guardrails_ai_config(cfg: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(cfg)
    out["endpoint_url"] = resolve_guardrails_ai_endpoint(cfg)
    return out


def find_platform_managed_guardrail(tenant_id: str, provider: str) -> Optional[Dict[str, Any]]:
    from guardrails.managed.store import guardrail_store

    for g in guardrail_store.list(tenant_id):
        if g["provider"] != provider:
            continue
        if g["config"].get("platform_managed"):
            return g
    return None