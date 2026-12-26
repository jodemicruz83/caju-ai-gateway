"""Metadata for guardrail engine integration pages (no secrets)."""

from __future__ import annotations

from typing import Any, Dict, List

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from guardrails.features import feature_store
from guardrails.managed.engine_status import build_engine_status
from guardrails.managed.platform_managed_api import (
    PlatformManagedUpdate,
    platform_managed_state,
    update_platform_managed,
)
from guardrails.managed.schemas import ENGINE_FEATURE_BY_PROVIDER, PROVIDERS
from guardrails.tenancy.auth import AuthContext
from guardrails.tenancy.deps import manage_auth
from guardrails.tenancy.store import tenancy_store

router = APIRouter(prefix="/api/engines", tags=["engines"])

CAJU_NATIVE_DETECTORS: List[Dict[str, str]] = [
    {"id": "caju_pii", "label": "PII / LGPD+GDPR (CPF/CNPJ checksum, Presidio)"},
    {"id": "caju_prompt_injection", "label": "Prompt injection (pt-BR + English)"},
    {"id": "caju_secrets", "label": "Secrets and API keys"},
    {"id": "caju_content_filter", "label": "Content filter (patterns and words)"},
    {"id": "caju_output_validation", "label": "Output validation (HTML/SQL)"},
]

CAJU_BASELINE_FLAGS = [
    "pii_detection",
    "pii_masking",
    "prompt_injection",
    "brazilian_recognizers",
    "secrets_detection",
    "output_handling",
    "pre_call_enforcement",
    "post_call_enforcement",
]

ON_FAIL_ACTIONS = [
    {"id": "block", "label": "Block (BLOCKED)"},
    {"id": "mask", "label": "Mask / redact (GUARDRAIL_INTERVENED)"},
    {"id": "log_only", "label": "Shadow only (logging_only mode)"},
]


def _engine_tenant(auth: AuthContext, tenant_id: Optional[str]) -> str:
    if auth.is_platform_admin():
        tid = tenant_id or "default"
        if tenancy_store.get_tenant(tid) is None:
            raise HTTPException(status_code=404, detail="tenant not found")
        return tid
    if tenant_id and tenant_id != auth.tenant_id:
        raise HTTPException(status_code=404, detail="tenant not found")
    if not auth.tenant_id:
        raise HTTPException(status_code=403, detail="tenant context required")
    return auth.tenant_id


@router.get("/status")
def engines_status(
    auth: AuthContext = Depends(manage_auth),
    tenant_id: Optional[str] = Query(None),
) -> Dict[str, Any]:
    tid = _engine_tenant(auth, tenant_id)
    return build_engine_status(tid)


@router.get("/platform-managed/{provider}")
def get_platform_managed_engine(
    provider: str,
    auth: AuthContext = Depends(manage_auth),
    tenant_id: Optional[str] = Query(None),
) -> Dict[str, Any]:
    tid = _engine_tenant(auth, tenant_id)
    if provider not in ("nemo_guardrails", "guardrails_ai"):
        raise HTTPException(status_code=404, detail="unknown platform provider")
    return platform_managed_state(tid, provider)  # type: ignore[arg-type]


@router.put("/platform-managed/{provider}")
def put_platform_managed_engine(
    provider: str,
    body: PlatformManagedUpdate,
    auth: AuthContext = Depends(manage_auth),
    tenant_id: Optional[str] = Query(None),
) -> Dict[str, Any]:
    tid = _engine_tenant(auth, tenant_id)
    if provider not in ("nemo_guardrails", "guardrails_ai"):
        raise HTTPException(status_code=404, detail="unknown platform provider")
    return update_platform_managed(tid, provider, body)  # type: ignore[arg-type]


@router.get("/caju")
def caju_native(
    auth: AuthContext = Depends(manage_auth),
    tenant_id: Optional[str] = Query(None),
) -> Dict[str, Any]:
    tid = _engine_tenant(auth, tenant_id)
    settings = feature_store.get()
    flags = [f for f in feature_store.effective_features(tid) if f["id"] in CAJU_BASELINE_FLAGS]
    caju_providers = [p for p in PROVIDERS if str(p["id"]).startswith("caju_")]
    return {
        "engine": "caju_native",
        "pipeline_position": "first",
        "description": (
            "Local Caju detectors and the baseline engine.scan pipeline always run before "
            "NeMo Guardrails and Guardrails AI."
        ),
        "active_profile": settings.active_profile,
        "profiles": ["lgpd", "gdpr", "strict"],
        "on_fail_actions": ON_FAIL_ACTIONS,
        "managed_detectors": CAJU_NATIVE_DETECTORS,
        "providers": caju_providers,
        "feature_flags": flags,
    }


@router.get("/integrations")
def engine_integrations(
    auth: AuthContext = Depends(manage_auth),
    tenant_id: Optional[str] = Query(None),
) -> Dict[str, Any]:
    tid = _engine_tenant(auth, tenant_id)
    engines: List[Dict[str, Any]] = []
    for provider_id, feature_id in ENGINE_FEATURE_BY_PROVIDER.items():
        meta = next((p for p in PROVIDERS if p["id"] == provider_id), None)
        feat = next((f for f in feature_store.effective_features(tid) if f["id"] == feature_id), None)
        engines.append(
            {
                "provider": provider_id,
                "feature_id": feature_id,
                "label": meta["label"] if meta else provider_id,
                "description": meta.get("description") if meta else "",
                "feature": feat,
            }
        )
    return {
        "pipeline_note": "External engines run after local Caju managed guardrails and engine.scan.",
        "engines": engines,
    }