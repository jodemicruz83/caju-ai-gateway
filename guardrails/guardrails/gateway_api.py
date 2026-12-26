"""Gateway management API (Portkey + OpenCode configuration snippets)."""

from __future__ import annotations

import os
import re
from typing import Any, Literal, Optional

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from guardrails.monitoring import event_store
from guardrails.tenancy.auth import AuthContext, authenticate_request
from guardrails.product_features import require_product_auth
from guardrails.tenancy.store import tenancy_store

router = APIRouter(prefix="/api/gateway", tags=["gateway"])

_SECRET_FIELD_RE = re.compile(
    r"(api_key|secret_key|aws_secret_access_key|token|password|authorization)",
    re.IGNORECASE,
)

ProviderLiteral = Literal[
    "bedrock",
    "openai",
    "anthropic",
    "openrouter",
    "openai_compatible",
    "groq",
]
StageLiteral = Literal["beforeRequestHook", "afterRequestHook"]

_WEBHOOK_KEY_PLACEHOLDER = "<CAJU_TENANT_APP_KEY>"

_PROVIDER_METADATA: dict[str, dict[str, Any]] = {
    "bedrock": {
        "provider_key_env": None,
        "default_model": "meta.llama3-1-8b-instruct-v1:0",
        "suggested_models": [
            "meta.llama3-1-8b-instruct-v1:0",
            "anthropic.claude-3-5-sonnet-20241022-v2:0",
        ],
        "requires_aws_region": True,
    },
    "openai": {
        "provider_key_env": "OPENAI_API_KEY",
        "default_model": "gpt-4o-mini",
        "suggested_models": ["gpt-4o-mini", "gpt-4o"],
        "requires_aws_region": False,
    },
    "anthropic": {
        "provider_key_env": "ANTHROPIC_API_KEY",
        "default_model": "claude-3-5-sonnet-20241022",
        "suggested_models": ["claude-3-5-sonnet-20241022", "claude-3-5-haiku-20241022"],
        "requires_aws_region": False,
    },
    "openrouter": {
        "provider_key_env": "OPENROUTER_API_KEY",
        "default_model": "openai/gpt-4o-mini",
        "suggested_models": ["openai/gpt-4o-mini", "anthropic/claude-3.5-sonnet"],
        "requires_aws_region": False,
    },
    "openai_compatible": {
        "provider_key_env": "OPENAI_API_KEY",
        "default_model": "gpt-4o-mini",
        "suggested_models": ["gpt-4o-mini"],
        "requires_aws_region": False,
    },
    "groq": {
        "provider_key_env": "GROQ_API_KEY",
        "default_model": "openai/gpt-oss-120b",
        "suggested_models": [
            "openai/gpt-oss-120b",
            "openai/gpt-oss-20b",
            "qwen/qwen3.8-27b",
        ],
        "requires_aws_region": False,
    },
}


def _provider_meta(provider: str) -> dict[str, Any]:
    return _PROVIDER_METADATA.get(provider, _PROVIDER_METADATA["bedrock"])


def _resolve_provider_key_env(cfg: dict[str, Any]) -> Optional[str]:
    provider = str(cfg.get("provider") or "bedrock")
    explicit = cfg.get("provider_key_env")
    if explicit:
        return str(explicit)
    fallback = _provider_meta(provider).get("provider_key_env")
    return str(fallback) if fallback else None


def apply_provider_defaults(payload: dict[str, Any]) -> dict[str, Any]:
    """Fill provider-specific defaults when fields are omitted (does not overwrite explicit values)."""
    out = dict(payload)
    provider = str(out.get("provider") or "bedrock")
    meta = _provider_meta(provider)
    if not out.get("provider_key_env") and meta.get("provider_key_env"):
        out["provider_key_env"] = meta["provider_key_env"]
    if not out.get("default_model"):
        out["default_model"] = meta["default_model"]
    if not meta.get("requires_aws_region"):
        out["region"] = None
    elif provider == "bedrock" and not out.get("region"):
        out["region"] = "sa-east-1"
    return out


def _manage_auth(request: Request) -> AuthContext:
    auth = authenticate_request(request)
    if auth.role == "tenant_app":
        raise HTTPException(
            status_code=403,
            detail="Gateway management APIs are not available for tenant_app keys",
        )
    return auth


def _resolve_tenant(auth: AuthContext, tenant_id: Optional[str]) -> str:
    if auth.is_platform_admin():
        if not tenant_id:
            raise HTTPException(status_code=400, detail="tenant_id is required for platform_admin")
        if tenancy_store.get_tenant(tenant_id) is None:
            raise HTTPException(status_code=404, detail="tenant not found")
        return tenant_id
    if not auth.tenant_id:
        raise HTTPException(status_code=403, detail="tenant context required")
    if tenant_id and tenant_id != auth.tenant_id:
        raise HTTPException(status_code=404, detail="tenant not found")
    return auth.tenant_id


def _ensure_open_gateway(auth: AuthContext, tenant_id: Optional[str]) -> str:
    tid = _resolve_tenant(auth, tenant_id)
    require_product_auth("open_gateway", auth, tid)
    return tid


def _reject_secret_fields(raw: dict[str, Any]) -> None:
    for key in raw:
        if _SECRET_FIELD_RE.search(key):
            raise HTTPException(
                status_code=422,
                detail=f"Field {key!r} is not allowed; store secrets in server environment only",
            )


class GatewayConfigBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: ProviderLiteral = "bedrock"
    region: Optional[str] = "sa-east-1"
    upstream_base_url: Optional[str] = None
    gateway_public_url: str = ""
    webhook_internal_url: str = "http://caju-guardrails-web:8080/v1/portkey/webhook"
    default_model: str = "meta.llama3-1-8b-instruct-v1:0"
    allowed_models: list[str] = Field(default_factory=list)
    provider_key_env: Optional[str] = None
    fallback_provider: Optional[ProviderLiteral] = None
    fallback_default_model: Optional[str] = None
    fallback_allowed_models: list[str] = Field(default_factory=list)
    fallback_provider_key_env: Optional[str] = None
    before_request_enabled: bool = True
    after_request_enabled: bool = True
    deny_on_block: bool = True
    fail_on_error: bool = False
    timeout_ms: int = Field(default=5000, ge=500, le=30000)
    strict_open_ai_compliance: bool = True

    @field_validator("upstream_base_url")
    @classmethod
    def _validate_upstream_url(cls, value: Optional[str], info: Any) -> Optional[str]:
        if value is None or value == "":
            return None
        if not value.startswith(("http://", "https://")):
            raise ValueError("upstream_base_url must use http or https")
        return value

    @model_validator(mode="after")
    def _provider_rules(self) -> "GatewayConfigBody":
        if self.provider == "openai_compatible" and not self.upstream_base_url:
            raise ValueError("upstream_base_url is required when provider is openai_compatible")
        meta = _provider_meta(self.provider)
        if not meta.get("requires_aws_region"):
            self.region = None
        return self


class GatewayTestBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    stage: StageLiteral
    text: str = Field(min_length=1, max_length=100_000)


def _webhook_check(cfg: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": "default.webhook",
        "parameters": {
            "webhookURL": cfg["webhook_internal_url"],
            "headers": {"X-Api-Key": _WEBHOOK_KEY_PLACEHOLDER},
            "timeout": int(cfg["timeout_ms"]),
            "failOnError": bool(cfg["fail_on_error"]),
        },
    }


def build_portkey_config(cfg: dict[str, Any]) -> dict[str, Any]:
    provider = str(cfg.get("provider") or "bedrock")
    meta = _provider_meta(provider)
    out: dict[str, Any] = {
        "strict_open_ai_compliance": bool(cfg.get("strict_open_ai_compliance", True)),
        "provider": provider,
        "default_model": str(cfg.get("default_model") or meta["default_model"]),
        "suggested_models": list(meta["suggested_models"]),
    }
    key_env = _resolve_provider_key_env(cfg)
    if key_env:
        out["provider_key_env"] = key_env
    if meta.get("requires_aws_region") and cfg.get("region"):
        out["aws_region"] = cfg["region"]
    if provider == "openai_compatible" and cfg.get("upstream_base_url"):
        out["custom_host"] = cfg["upstream_base_url"]
    if cfg.get("before_request_enabled", True):
        out["before_request_hooks"] = [
            {
                "id": "caju-input",
                "type": "guardrail",
                "deny": bool(cfg.get("deny_on_block", True)),
                "checks": [_webhook_check(cfg)],
            }
        ]
    if cfg.get("after_request_enabled", True):
        out["after_request_hooks"] = [
            {
                "id": "caju-output",
                "type": "guardrail",
                "deny": bool(cfg.get("deny_on_block", True)),
                "checks": [_webhook_check(cfg)],
            }
        ]
    return out


def _model_list(cfg: dict[str, Any]) -> list[str]:
    allowed = [str(m).strip() for m in (cfg.get("allowed_models") or []) if str(m).strip()]
    if allowed:
        return allowed
    return [str(cfg.get("default_model") or "meta.llama3-1-8b-instruct-v1:0")]


def _portkey_provider_header(cfg: dict[str, Any]) -> str:
    provider = str(cfg.get("provider") or "bedrock")
    if provider == "openai_compatible":
        return "openai"
    return provider


def build_opencode_snippet(cfg: dict[str, Any]) -> dict[str, Any]:
    base = (cfg.get("gateway_public_url") or "").rstrip("/") or "https://your-gateway.example.com/gateway/v1"
    models = {mid: {"name": mid} for mid in _model_list(cfg)}
    provider = str(cfg.get("provider") or "bedrock")
    block: dict[str, Any] = {
        "npm": "@ai-sdk/openai-compatible",
        "baseURL": base,
        "apiKey": "{env:CAJU_GATEWAY_API_KEY}",
        "models": models,
        "headers": {"x-portkey-provider": _portkey_provider_header(cfg)},
    }
    key_env = _resolve_provider_key_env(cfg)
    if key_env:
        block["headers"]["x-portkey-provider-key-env"] = key_env
    if provider == "openai_compatible" and cfg.get("upstream_base_url"):
        block["headers"]["x-portkey-custom-host"] = cfg["upstream_base_url"]
    elif provider == "bedrock" and cfg.get("region"):
        block["headers"]["x-portkey-aws-region"] = cfg["region"]
    return {"provider": {"caju-gateway": block}}


def _env_configured(name: Optional[str]) -> bool:
    if not name:
        return False
    return bool(os.environ.get(name, "").strip())


def _envelope(cfg: dict[str, Any], *, tenant_id: Optional[str] = None) -> dict[str, Any]:
    enriched = dict(cfg)
    enriched["groq_env_configured"] = _env_configured("GROQ_API_KEY")
    enriched["openrouter_env_configured"] = _env_configured("OPENROUTER_API_KEY")
    if tenant_id:
        enriched["tenant_app_key"] = tenancy_store.tenant_app_key_meta(tenant_id)
    return {
        "config": enriched,
        "portkey_config": build_portkey_config(cfg),
        "opencode_snippet": build_opencode_snippet(cfg),
    }


@router.post("/tenant-app-key/rotate", status_code=201)
def rotate_tenant_app_key(
    request: Request,
    tenant_id: Optional[str] = Query(None),
) -> dict[str, Any]:
    auth = _manage_auth(request)
    if auth.role not in ("tenant_admin", "platform_admin"):
        raise HTTPException(status_code=403, detail="only tenant_admin or platform_admin can rotate gateway keys")
    tid = _ensure_open_gateway(auth, tenant_id)
    try:
        rotated = tenancy_store.rotate_tenant_app_key(tid)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    tenancy_store.audit(
        tenant_id=tid,
        key_prefix=auth.key_prefix,
        role=auth.role,
        action="rotate_gateway_key",
        resource_type="api_key",
        resource_id=rotated["id"],
    )
    return {
        "id": rotated["id"],
        "tenant_id": tid,
        "role": rotated["role"],
        "key_prefix": rotated["key_prefix"],
        "api_key": rotated["api_key"],
        "created_at": rotated["created_at"],
    }


@router.get("/config")
def get_gateway_config(
    request: Request,
    tenant_id: Optional[str] = Query(None),
) -> dict[str, Any]:
    auth = _manage_auth(request)
    tid = _ensure_open_gateway(auth, tenant_id)
    cfg = tenancy_store.get_gateway_config(tid)
    return _envelope(cfg, tenant_id=tid)


async def _parse_gateway_config(request: Request) -> GatewayConfigBody:
    try:
        raw = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=422, detail="invalid JSON body") from exc
    if not isinstance(raw, dict):
        raise HTTPException(status_code=422, detail="JSON object expected")
    _reject_secret_fields(raw)
    try:
        return GatewayConfigBody.model_validate(raw)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.put("/config")
async def put_gateway_config(
    request: Request,
    tenant_id: Optional[str] = Query(None),
) -> dict[str, Any]:
    auth = _manage_auth(request)
    if auth.role not in ("tenant_admin", "platform_admin"):
        raise HTTPException(status_code=403, detail="only tenant_admin or platform_admin can update gateway config")
    tid = _ensure_open_gateway(auth, tenant_id)
    body = await _parse_gateway_config(request)
    payload = apply_provider_defaults(body.model_dump())
    saved = tenancy_store.save_gateway_config(tid, payload)
    tenancy_store.audit(
        tenant_id=tid,
        key_prefix=auth.key_prefix,
        role=auth.role,
        action="gateway.config.updated",
        resource_type="gateway_config",
        resource_id=tid,
    )
    return _envelope(saved, tenant_id=tid)


def _verdict_label(action: str) -> str:
    if action == "BLOCKED":
        return "BLOCK"
    if action == "GUARDRAIL_INTERVENED":
        return "MASK"
    return "ALLOW"


@router.post("/test")
def gateway_test(body: GatewayTestBody, request: Request) -> dict[str, Any]:
    from guardrails.app import LiteLLMGuardrailRequest, _run_guardrail

    auth = _manage_auth(request)
    _ensure_open_gateway(auth, auth.tenant_id)
    if not auth.tenant_id:
        raise HTTPException(status_code=403, detail="tenant context required")
    input_type: Literal["request", "response"] = (
        "request" if body.stage == "beforeRequestHook" else "response"
    )
    gr_body = LiteLLMGuardrailRequest(
        texts=[body.text],
        input_type=input_type,
        model="gateway-playground",
        additional_provider_specific_params={"app_id": "gateway-ui", "model": "gateway-playground"},
    )
    import time

    started = time.perf_counter()
    outcome = _run_guardrail(
        gr_body,
        endpoint="/api/gateway/test",
        request=request,
        auth=auth,
    )
    latency_ms = round((time.perf_counter() - started) * 1000, 2)
    texts = outcome.texts or []
    masked_text = texts[0] if texts else body.text
    transformed = outcome.action == "GUARDRAIL_INTERVENED"
    if outcome.action == "NONE":
        masked_text = body.text
    findings: dict[str, Any] = {
        "masked_entity_count": outcome.masked_entity_count or {},
    }
    return {
        "verdict": _verdict_label(outcome.action),
        "action": outcome.action,
        "blocked_reason": outcome.blocked_reason,
        "masked_text": masked_text,
        "transformed": transformed,
        "latency_ms": latency_ms,
        "findings": findings,
    }


@router.get("/events")
def gateway_events(
    request: Request,
    tenant_id: Optional[str] = Query(None),
    limit: int = Query(25, ge=1, le=100),
) -> dict[str, Any]:
    auth = _manage_auth(request)
    tid = _ensure_open_gateway(auth, tenant_id)
    data = event_store.events(period="7d", limit=limit, tenant_id=tid)
    return {"events": data["events"], "total": data["total"], "limit": limit}