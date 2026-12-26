"""Default Caju native guardrail presets (idempotent per tenant + preset key)."""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Tuple

from guardrails.managed.platform_services import (
    GUARDRAILS_AI_PLATFORM_CONFIG,
    GUARDRAILS_AI_PLATFORM_GUARDRAIL_NAME,
    NEMO_PLATFORM_CONFIG,
    NEMO_PLATFORM_GUARDRAIL_NAME,
)

PRESET_KEY = "caju_platform_preset"

CAJU_NATIVE_PRESETS: List[Dict[str, Any]] = [
    {
        "preset_key": "caju_native_pii",
        "name": "Caju LGPD & GDPR PII",
        "provider": "caju_pii",
        "mode": "pre_call",
        "always_on": True,
        "config": {
            PRESET_KEY: "caju_native_pii",
            "entities": [],
            "threshold": 0.5,
            "data_regime": "tenant",
        },
    },
    {
        "preset_key": "caju_native_prompt_injection",
        "name": "Caju Prompt Injection & Jailbreak",
        "provider": "caju_prompt_injection",
        "mode": "pre_call",
        "always_on": True,
        "config": {PRESET_KEY: "caju_native_prompt_injection"},
    },
    {
        "preset_key": "caju_native_secrets",
        "name": "Caju Secrets & Credentials",
        "provider": "caju_secrets",
        "mode": "pre_call",
        "always_on": True,
        "config": {PRESET_KEY: "caju_native_secrets", "action": "MASK"},
    },
    {
        "preset_key": "caju_native_output_validation",
        "name": "Caju Output Validation",
        "provider": "caju_output_validation",
        "mode": "post_call",
        "always_on": True,
        "config": {
            PRESET_KEY: "caju_native_output_validation",
            "html_action": "sanitize",
            "sql_action": "block",
        },
    },
    {
        "preset_key": "caju_native_content_filter",
        "name": "Caju Content Filter",
        "provider": "caju_content_filter",
        "mode": "pre_call",
        "always_on": False,
        "config": {PRESET_KEY: "caju_native_content_filter", "patterns": [], "words": []},
    },
    {
        "preset_key": "caju_native_limits",
        "name": "Caju Consumption Limits",
        "provider": "caju_limits",
        "mode": "pre_call",
        "always_on": False,
        "config": {PRESET_KEY: "caju_native_limits", "max_chars": 24000, "requests_per_minute": None},
    },
]

PLATFORM_ENGINE_PRESETS: List[Tuple[str, str, str, Dict[str, Any]]] = [
    (
        "platform_nemo_guardrails",
        NEMO_PLATFORM_GUARDRAIL_NAME,
        "nemo_guardrails",
        {**NEMO_PLATFORM_CONFIG, PRESET_KEY: "platform_nemo_guardrails"},
    ),
    (
        "platform_guardrails_ai",
        GUARDRAILS_AI_PLATFORM_GUARDRAIL_NAME,
        "guardrails_ai",
        {**GUARDRAILS_AI_PLATFORM_CONFIG, PRESET_KEY: "platform_guardrails_ai"},
    ),
]

BOOTSTRAP_TENANT_IDS = ("default", "acme-demo")

CANONICAL_PRESET_NAMES = frozenset(
    {p["name"] for p in CAJU_NATIVE_PRESETS}
    | {NEMO_PLATFORM_GUARDRAIL_NAME, GUARDRAILS_AI_PLATFORM_GUARDRAIL_NAME}
)


def _has_preset_key(rows: List[Dict[str, Any]], preset_key: str) -> bool:
    for g in rows:
        if str(g["config"].get(PRESET_KEY) or "") == preset_key:
            return True
    return False


def _legacy_platform_engine(rows: List[Dict[str, Any]], provider: str) -> bool:
    return any(
        g["provider"] == provider and g["config"].get("platform_managed") for g in rows
    )


def ensure_native_and_platform_presets(tenant_id: str) -> Dict[str, Any]:
    """Create missing default guardrails; never update existing records."""
    from guardrails.managed.store import guardrail_store

    created: Dict[str, str] = {}
    rows = guardrail_store.list(tenant_id)

    for spec in CAJU_NATIVE_PRESETS:
        key = str(spec["preset_key"])
        if _has_preset_key(rows, key):
            continue
        g = guardrail_store.create(
            tenant_id,
            spec["name"],
            spec["provider"],
            spec["mode"],
            bool(spec["always_on"]),
            dict(spec["config"]),
        )
        created[key] = g["id"]
        rows.append(g)

    for preset_key, name, provider, cfg in PLATFORM_ENGINE_PRESETS:
        if _has_preset_key(rows, preset_key) or _legacy_platform_engine(rows, provider):
            continue
        g = guardrail_store.create(
            tenant_id,
            name,
            provider,
            "logging_only",
            False,
            dict(cfg),
        )
        created[preset_key] = g["id"]
        rows.append(g)

    return created


def bootstrap_known_tenants() -> None:
    """Backfill presets for existing tenants without issuing keys or overwriting configs."""
    from guardrails.tenancy.store import tenancy_store

    for tid in BOOTSTRAP_TENANT_IDS:
        if tenancy_store.get_tenant(tid) is None:
            continue
        ensure_native_and_platform_presets(tid)