"""Runtime integration status for engine pages (no secrets)."""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from guardrails.managed.platform_services import (
    find_platform_managed_guardrail,
    resolve_guardrails_ai_endpoint,
    resolve_nemo_endpoint,
)
from guardrails.managed.schemas import ENGINE_FEATURE_BY_PROVIDER
from guardrails.managed.store import guardrail_store

_AWAITING_AWS_SYNC = frozenset({"draft_local", "pending_aws_sync", "awaiting_aws_access"})


def _env_configured(name: Optional[str]) -> bool:
    if not name:
        return False
    return bool(os.environ.get(name, "").strip())


def _http_reachable(url: str, timeout: float = 1.5) -> bool:
    try:
        import httpx

        parsed = urlparse(url)
        if not parsed.scheme or not parsed.netloc:
            return False
        with httpx.Client(timeout=timeout, follow_redirects=False) as client:
            for method, path in (("HEAD", url), ("GET", url)):
                try:
                    res = client.request(method, path)
                    if res.status_code < 500:
                        return True
                except httpx.HTTPError:
                    continue
    except Exception:  # noqa: BLE001
        return False
    return False


def _platform_optional_status(
    tenant_id: str,
    provider: str,
    resolve_endpoint,
) -> Dict[str, Any]:
    g = find_platform_managed_guardrail(tenant_id, provider)
    if g:
        cfg = g["config"]
        if cfg.get("enabled") is False:
            return {
                "provider": provider,
                "badge": "Not Deployed",
                "detail": "Platform-managed integration is disabled for this tenant.",
                "live": False,
            }
        url = resolve_endpoint(cfg)
        live = _http_reachable(url)
        return {
            "provider": provider,
            "badge": "Connected" if live else "Not Deployed",
            "detail": f"Platform-managed service at {url}.",
            "live": live,
        }
    legacy = [x for x in guardrail_store.list(tenant_id) if x["provider"] == provider]
    if not legacy:
        label = "NeMo Guardrails" if provider == "nemo_guardrails" else "Guardrails AI"
        return {
            "provider": provider,
            "badge": "Not Deployed",
            "detail": f"Enable the platform-managed {label} card or add a custom configuration.",
            "live": False,
        }
    cfg = legacy[0]["config"]
    url = str(cfg.get("endpoint_url") or "").strip() or resolve_endpoint(cfg)
    live = _http_reachable(url) if url else False
    return {
        "provider": provider,
        "badge": "Connected" if live else "Not Deployed",
        "detail": f"Custom endpoint at {url}." if url else "Guardrail record exists without a reachable endpoint.",
        "live": live,
    }


def _nemo_status(tenant_id: str) -> Dict[str, Any]:
    return _platform_optional_status(tenant_id, "nemo_guardrails", resolve_nemo_endpoint)


def _guardrails_ai_status(tenant_id: str) -> Dict[str, Any]:
    return _platform_optional_status(tenant_id, "guardrails_ai", resolve_guardrails_ai_endpoint)


def build_engine_status(tenant_id: str) -> Dict[str, Any]:
    engines: List[Dict[str, Any]] = [
        {
            "provider": "caju_native",
            "feature_id": None,
            "badge": "Active (Native)",
            "detail": (
                "Caju AI runs in-process in the API container, including Microsoft Presidio PII detection "
                "and spaCy models — no separate Presidio pod is required."
            ),
            "live": True,
        },
        {**_nemo_status(tenant_id), "feature_id": ENGINE_FEATURE_BY_PROVIDER["nemo_guardrails"]},
        {**_guardrails_ai_status(tenant_id), "feature_id": ENGINE_FEATURE_BY_PROVIDER["guardrails_ai"]},
    ]
    return {
        "tenant_id": tenant_id,
        "engines": engines,
        "env": {
            "groq_env_configured": _env_configured("GROQ_API_KEY"),
            "openrouter_env_configured": _env_configured("OPENROUTER_API_KEY"),
        },
    }