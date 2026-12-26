"""Default gateway, API keys, and native presets for new tenants."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from guardrails.tenancy.native_presets import ensure_native_and_platform_presets

GROQ_PRIMARY_MODELS = [
    "openai/gpt-oss-120b",
    "openai/gpt-oss-20b",
    "qwen/qwen3.8-27b",
]

DEMO_TENANTS: List[Tuple[str, str]] = [
    ("default", "Default"),
    ("acme-demo", "Acme Demo"),
]


def default_gateway_payload() -> Dict[str, Any]:
    from guardrails.gateway_api import apply_provider_defaults

    raw = {
        "provider": "groq",
        "region": None,
        "upstream_base_url": None,
        "gateway_public_url": "",
        "webhook_internal_url": "http://caju-guardrails-web:8080/v1/portkey/webhook",
        "default_model": "openai/gpt-oss-120b",
        "allowed_models": list(GROQ_PRIMARY_MODELS),
        "provider_key_env": "GROQ_API_KEY",
        "fallback_provider": "openrouter",
        "fallback_default_model": "openai/gpt-4o-mini",
        "fallback_allowed_models": ["openai/gpt-4o-mini", "anthropic/claude-3.5-sonnet"],
        "fallback_provider_key_env": "OPENROUTER_API_KEY",
        "before_request_enabled": True,
        "after_request_enabled": True,
        "deny_on_block": True,
        "fail_on_error": False,
        "timeout_ms": 5000,
        "strict_open_ai_compliance": True,
    }
    return apply_provider_defaults(raw)


def _demo_pii_override(demo_variant: Optional[str]) -> Optional[Dict[str, Any]]:
    if demo_variant == "acme-demo":
        return {
            "name": "Acme Demo PII baseline",
            "config": {
                "entities": [{"entity": "PERSON", "action": "MASK"}, {"entity": "EMAIL_ADDRESS", "action": "MASK"}],
                "threshold": 0.65,
            },
        }
    return None


def provision_tenant_assets(
    tenant_id: str,
    *,
    demo_variant: Optional[str] = None,
    issue_app_key: bool = True,
) -> Dict[str, Any]:
    """Idempotently ensure gateway preset, native presets, and tenant_app key."""
    from guardrails.managed.store import guardrail_store
    from guardrails.tenancy.store import tenancy_store

    out: Dict[str, Any] = {"tenant_id": tenant_id, "created": {}}

    gw = tenancy_store.get_gateway_config(tenant_id)
    if not gw.get("saved"):
        tenancy_store.save_gateway_config(tenant_id, default_gateway_payload())
        out["created"]["gateway"] = True

    if issue_app_key:
        existing = tenancy_store.list_keys(tenant_id)
        has_app = any(k["role"] == "tenant_app" and not k["revoked"] for k in existing)
        if not has_app:
            key_row = tenancy_store.create_api_key(tenant_id, "tenant_app")
            out["created"]["tenant_app_key"] = {
                "id": key_row["id"],
                "key_prefix": key_row["key_prefix"],
                "api_key": key_row["api_key"],
            }

    preset_created = ensure_native_and_platform_presets(tenant_id)
    out["created"].update(preset_created)

    demo = _demo_pii_override(demo_variant)
    if demo:
        names = {g["name"].lower() for g in guardrail_store.list(tenant_id)}
        if demo["name"].lower() not in names:
            g = guardrail_store.create(
                tenant_id,
                demo["name"],
                "caju_pii",
                "pre_call",
                False,
                demo["config"],
            )
            out["created"]["demo_pii"] = g["id"]

    return out


def seed_demo_tenants() -> List[Tuple[str, str]]:
    """Ensure the generic demo tenants (default, acme-demo) exist with native presets."""
    from guardrails.tenancy.store import tenancy_store

    touched: List[Tuple[str, str]] = []
    for tid, name in DEMO_TENANTS:
        tenancy_store.ensure_tenant(tid, name)
        provision_tenant_assets(tid, demo_variant=tid, issue_app_key=False)
        touched.append((tid, name))
    return touched
