"""FastAPI guardrails sidecar (v6) — API only; dashboard is a separate container."""

from __future__ import annotations

from dataclasses import asdict
import logging
import os
import time
from typing import Any, Literal, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from pydantic import BaseModel, ConfigDict, Field

from guardrails.catalog import catalog_payload
from guardrails.engine import GuardrailsEngine
from guardrails.features import feature_store
from guardrails.managed.api import managed_alias_router, router as managed_router
from guardrails.managed.engines_api import router as engines_router
from guardrails.tenancy.auth import (
    AuthContext,
    authenticate_api_key_request,
    authenticate_request,
    check_body_tenant,
    require_platform_admin,
)
from guardrails.tenancy.auth_api import router as portal_auth_router
from guardrails.tenancy.platform_users_api import router as platform_users_router
from guardrails.tenancy.portal_middleware import PortalStageMiddleware
from guardrails.tenancy.cors_credentials import StripCredentialsOnBadOriginMiddleware
from guardrails.tenancy.portal_security import portal_origins
from guardrails.tenancy.store import tenancy_store, validate_key_pepper_for_runtime
from guardrails.tenancy.platform_api import router as platform_router
from guardrails.tenancy.tenants_api import router as tenants_router
from guardrails.tenancy.session_api import router as session_router
from guardrails.managed.apply import merge_managed_outcomes, partition_guardrails, run_managed
from guardrails.consumption import (
    builtin_max_chars_for_endpoint,
    check_consumption,
    consumption_error,
    resolve_requested,
)
from guardrails.gateway_api import router as gateway_router
from guardrails.monitoring import TimeRangeError, _entity_actions_for_outcome, event_store
from guardrails import rate_limit as rate_limit_mod
from guardrails.pipeline.types import ScanOutcome
from guardrails.stats import stats_store
from guardrails.portkey_webhook import router as portkey_router
from guardrails.product_features import products_payload, validate_boot

REQUESTS_TOTAL = Counter(
    "guardrails_requests_total",
    "Guardrail scans",
    ["input_type", "action"],
)
LATENCY = Histogram(
    "guardrails_scan_latency_seconds",
    "Scan latency",
    buckets=(0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
)

DEFAULT_PROFILE = os.environ.get("GUARDRAILS_PROFILE", "lgpd")
engine = GuardrailsEngine(default_profile=DEFAULT_PROFILE)

_log = logging.getLogger("guardrails.monitoring")


def _caju_env() -> str:
    return os.environ.get("CAJU_ENV", "dev").strip().lower()


def _api_docs_enabled() -> bool:
    if os.environ.get("CAJU_ENABLE_DOCS", "").strip().lower() in ("1", "true", "yes"):
        return True
    return _caju_env() == "dev"


def _metrics_internal_only() -> bool:
    explicit = os.environ.get("CAJU_METRICS_INTERNAL_ONLY", "").strip().lower()
    if explicit in ("0", "false", "no", "off"):
        return False
    if explicit in ("1", "true", "yes"):
        return True
    return _caju_env() != "dev"


_docs = _api_docs_enabled()


class LiteLLMGuardrailRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    texts: list[str] | None = None
    input_type: Literal["request", "response"] = "request"
    litellm_call_id: str | None = None
    litellm_trace_id: str | None = None
    model: str | None = None
    request_data: dict[str, Any] | None = None
    additional_provider_specific_params: dict[str, object] | None = None
    guardrails: list[str] | None = None


class LiteLLMGuardrailResponse(BaseModel):
    action: Literal["NONE", "BLOCKED", "GUARDRAIL_INTERVENED"]
    blocked_reason: str | None = None
    texts: list[str] | None = None
    masked_entity_count: dict[str, int] = Field(default_factory=dict)


class FeatureToggleBody(BaseModel):
    enabled: bool | None = None
    reset: bool = False


class ProfileBody(BaseModel):
    profile: Literal["lgpd", "gdpr", "strict"]


app = FastAPI(
    title="Caju AI Gateway",
    description="Open-source AI gateway guardrails: prompt injection, PII masking, secrets, URL safety, rate limits, audit and monitoring",
    version="0.6.0",
    docs_url="/docs" if _docs else None,
    redoc_url="/redoc" if _docs else None,
    openapi_url="/openapi.json" if _docs else None,
)

app.include_router(managed_router)
app.include_router(managed_alias_router)
app.include_router(engines_router)
app.include_router(platform_router)
app.include_router(tenants_router)
app.include_router(platform_users_router)
app.include_router(portal_auth_router)
app.include_router(session_router)
app.include_router(gateway_router)
app.include_router(portkey_router)

app.add_middleware(PortalStageMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=sorted(portal_origins()),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(StripCredentialsOnBadOriginMiddleware)


@app.on_event("startup")
def _startup_guardrails() -> None:
    validate_key_pepper_for_runtime()
    validate_boot()
    from guardrails.tenancy.native_presets import bootstrap_known_tenants

    bootstrap_known_tenants()


def _meta_from_request(body: LiteLLMGuardrailRequest, auth: AuthContext) -> dict[str, str]:
    extra = body.additional_provider_specific_params or {}
    req_meta = body.request_data or {}
    body_tenant = (
        extra.get("tenant_id")
        or req_meta.get("user_api_key_team_id")
        or req_meta.get("user_api_key_user_id")
    )
    check_body_tenant(auth, body_tenant)
    if not auth.tenant_id:
        raise HTTPException(status_code=403, detail="chave sem tenant não pode chamar /v1/guardrail")
    app_id = str(extra.get("app_id") or req_meta.get("user_api_key_alias") or "default")
    model = str(body.model or extra.get("model") or "fake-llm")
    return {"tenant_id": auth.tenant_id, "app_id": app_id, "model": model}


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


def _guardrail_api_key_auth(request: Request) -> AuthContext:
    return authenticate_api_key_request(request)


@app.get("/metrics")
def metrics(request: Request) -> Response:
    if _metrics_internal_only():
        host = request.client.host if request.client else ""
        if host not in ("127.0.0.1", "::1", "testclient"):
            raise HTTPException(status_code=404, detail="not found")
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


def _manage_auth(request: Request) -> AuthContext:
    auth = authenticate_request(request)
    if auth.role == "tenant_app":
        raise HTTPException(
            status_code=403,
            detail="Monitoring and management APIs are not available for tenant_app keys",
        )
    return auth


@app.get("/api/catalog")
def api_catalog(auth: AuthContext = Depends(_manage_auth)) -> dict[str, object]:
    return catalog_payload()


def _platform_admin_auth(request: Request) -> AuthContext:
    auth = authenticate_request(request)
    require_platform_admin(auth)
    return auth


def _features_target_tenant(
    auth: AuthContext, tenant_id: Optional[str], *, for_global: bool = False
) -> Optional[str]:
    if auth.role == "tenant_app":
        raise HTTPException(
            status_code=403,
            detail="Feature APIs are not available for tenant_app keys",
        )
    if auth.is_platform_admin():
        if for_global:
            if tenant_id:
                raise HTTPException(
                    status_code=400,
                    detail="omit tenant_id when changing global defaults",
                )
            return None
        return tenant_id
    if not auth.tenant_id:
        raise HTTPException(status_code=403, detail="chave sem tenant")
    if tenant_id and tenant_id != auth.tenant_id:
        raise HTTPException(status_code=403, detail="tenant_mismatch")
    return auth.tenant_id


def _features_payload(tenant_id: Optional[str]) -> dict[str, object]:
    settings = feature_store.get()
    tid = tenant_id or "default"
    products = products_payload(tid)
    return {
        "open_gateway": products["open_gateway"],
        "mode": products["mode"],
        "product_set": products.get("product_set", []),
        "active_profile": settings.active_profile,
        "features": feature_store.effective_features(tenant_id),
    }


@app.get("/api/dashboard/overview")
def dashboard_overview(
    request: Request,
    tenant_id: Optional[str] = Query(None),
    auth: AuthContext = Depends(_manage_auth),
) -> dict[str, object]:
    if auth.is_platform_admin():
        feature_tid = tenant_id or "default"
        if tenancy_store.get_tenant(feature_tid) is None:
            raise HTTPException(status_code=404, detail="tenant not found")
        filter_tid = tenant_id
    else:
        if tenant_id and tenant_id != auth.tenant_id:
            raise HTTPException(status_code=404, detail="tenant not found")
        filter_tid = auth.tenant_id
        feature_tid = auth.tenant_id or "default"
    snap = stats_store.snapshot(tenant_id=filter_tid)
    settings = feature_store.get()
    return {
        "product": snap.product,
        "brand": "Caju AI",
        "uptime_seconds": snap.uptime_seconds,
        "totals": snap.totals,
        "entity_counts": snap.entity_counts,
        "avg_latency_ms": snap.avg_latency_ms,
        "last_scan_at_ms": snap.last_scan_at_ms,
        "active_profile": settings.active_profile,
        "features": feature_store.effective_features(feature_tid),
        "recent_events": snap.recent_events,
        "agents": [
            {
                "id": d["id"],
                "description": d["description"],
                "permissions": ["enforce_block"],
                "kind": "detector",
                "owasp": d["owasp"],
            }
            for d in catalog_payload()["detectors"]
        ],
        "connectors": [],
    }


@app.get("/api/monitoring/summary")
def monitoring_summary(
    request: Request,
    period: str = Query("24h"),
    tenant_id: Optional[str] = Query(None),
    from_ms: Optional[int] = Query(None, alias="from"),
    to_ms: Optional[int] = Query(None, alias="to"),
) -> dict[str, object]:
    auth = _manage_auth(request)
    filter_tid = tenant_id if auth.is_platform_admin() else auth.tenant_id
    try:
        return event_store.summary(
            period, tenant_id=filter_tid, from_ms=from_ms, to_ms=to_ms
        )
    except TimeRangeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/monitoring/events")
def monitoring_events(
    request: Request,
    period: str = Query("24h"),
    outcome: Optional[str] = Query(None),
    guardrail: Optional[str] = Query(None),
    category: Optional[str] = Query(None),
    limit: int = Query(200, ge=1, le=500),
    offset: int = Query(0, ge=0),
    tenant_id: Optional[str] = Query(None),
    from_ms: Optional[int] = Query(None, alias="from"),
    to_ms: Optional[int] = Query(None, alias="to"),
) -> dict[str, object]:
    auth = _manage_auth(request)
    filter_tid = tenant_id if auth.is_platform_admin() else auth.tenant_id
    try:
        return event_store.events(
            period,
            outcome=outcome,
            guardrail=guardrail,
            category=category,
            limit=limit,
            offset=offset,
            tenant_id=filter_tid,
            from_ms=from_ms,
            to_ms=to_ms,
        )
    except TimeRangeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/features")
def list_features(
    response: Response,
    request: Request,
    tenant_id: Optional[str] = Query(None),
    auth: AuthContext = Depends(_manage_auth),
) -> dict[str, object]:
    response.headers["Cache-Control"] = "no-store"
    effective_tid = _features_target_tenant(auth, tenant_id, for_global=False)
    if auth.is_platform_admin() and not tenant_id:
        effective_tid = "default"
    return _features_payload(effective_tid)


@app.patch("/api/features/{feature_id}")
def toggle_feature(
    feature_id: str,
    body: FeatureToggleBody,
    request: Request,
    tenant_id: Optional[str] = Query(None),
    auth: AuthContext = Depends(_manage_auth),
) -> dict[str, object]:
    if body.reset:
        if body.enabled is not None:
            raise HTTPException(status_code=400, detail="use either reset or enabled, not both")
        target = _features_target_tenant(auth, tenant_id, for_global=False)
        if not target:
            raise HTTPException(status_code=400, detail="tenant_id required to reset an override")
        try:
            updated = feature_store.set_tenant_override(target, feature_id, enabled=None)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=f"feature not found: {feature_id}") from exc
        tenancy_store.audit(
            tenant_id=target,
            key_prefix=auth.key_prefix,
            role=auth.role,
            action="feature.reset",
            resource_type="feature",
            resource_id=feature_id,
        )
        return {"feature": updated}

    if auth.is_platform_admin() and not tenant_id:
        if body.enabled is None:
            raise HTTPException(status_code=400, detail="enabled is required")
        try:
            updated_flag = feature_store.set_feature(feature_id, body.enabled)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=f"feature not found: {feature_id}") from exc
        tenancy_store.audit(
            tenant_id=None,
            key_prefix=auth.key_prefix,
            role=auth.role,
            action="feature.global_set",
            resource_type="feature",
            resource_id=feature_id,
        )
        row = asdict(updated_flag)
        row["default_enabled"] = updated_flag.enabled
        row["overridden"] = False
        return {"feature": row}

    target = _features_target_tenant(auth, tenant_id, for_global=False)
    if not target:
        raise HTTPException(status_code=400, detail="tenant_id required")
    if body.enabled is None:
        raise HTTPException(status_code=400, detail="enabled is required")
    try:
        updated = feature_store.set_tenant_override(target, feature_id, enabled=body.enabled)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"feature not found: {feature_id}") from exc
    tenancy_store.audit(
        tenant_id=target,
        key_prefix=auth.key_prefix,
        role=auth.role,
        action="feature.override",
        resource_type="feature",
        resource_id=f"{feature_id}={body.enabled}",
    )
    return {"feature": updated}


@app.put("/api/settings/profile")
def set_profile(body: ProfileBody, auth: AuthContext = Depends(_platform_admin_auth)) -> dict[str, object]:
    settings = feature_store.set_profile(body.profile)
    return {
        "active_profile": settings.active_profile,
        "features": [f.__dict__ for f in settings.features.values()],
    }


@app.get("/api/agents")
def list_agents(auth: AuthContext = Depends(_manage_auth)) -> dict[str, object]:
    return {
        "agents": [
            {
                "id": d["id"],
                "description": d["description"],
                "permissions": ["enforce_block"],
                "kind": "detector",
                "owasp": d["owasp"],
            }
            for d in catalog_payload()["detectors"]
        ]
    }


@app.get("/api/connectors")
def list_connectors(auth: AuthContext = Depends(_manage_auth)) -> dict[str, object]:
    return {
        "subguardrails": [
            {"id": d["id"], "description": d["description"], "kind": "detector"}
            for d in catalog_payload()["detectors"]
        ],
        "health": [{"id": d["id"], "status": "ok", "detail": "in-process"} for d in catalog_payload()["detectors"]],
        "note": "v6 uses a unified pipeline; detectors are listed in GET /api/catalog.",
    }


def _gone(detail: str) -> None:
    raise HTTPException(status_code=410, detail=detail)


@app.api_route("/api/finops/{path:path}", methods=["GET", "PUT", "POST", "PATCH", "DELETE"])
@app.get("/api/finops")
def finops_gone(path: str = "") -> dict[str, object]:
    _gone("FinOps removed in v6")
    return {}


@app.api_route("/api/slms/{path:path}", methods=["GET", "PUT", "POST", "PATCH", "DELETE"])
@app.get("/api/slms")
def slms_gone(path: str = "") -> dict[str, object]:
    _gone("SLM removed in v6")
    return {}


def _response_from_outcome(outcome) -> LiteLLMGuardrailResponse:
    entity_counts = outcome.entity_counts or {}
    extra: dict[str, object] = {}
    if outcome.action == "BLOCKED":
        return LiteLLMGuardrailResponse(
            action="BLOCKED",
            blocked_reason=outcome.blocked_reason or "policy_violation",
            masked_entity_count=entity_counts,
            **extra,
        )
    if outcome.action == "GUARDRAIL_INTERVENED":
        return LiteLLMGuardrailResponse(
            action="GUARDRAIL_INTERVENED",
            texts=outcome.texts,
            masked_entity_count=entity_counts,
            **extra,
        )
    return LiteLLMGuardrailResponse(
        action="NONE",
        masked_entity_count=entity_counts,
        **extra,
    )


def _guardrail_response_json(resp: LiteLLMGuardrailResponse) -> dict[str, object]:
    return resp.model_dump()


def _run_guardrail(
    body: LiteLLMGuardrailRequest,
    *,
    endpoint: str,
    request: Request,
    auth: AuthContext,
) -> LiteLLMGuardrailResponse:
    if auth.role == "platform_admin":
        raise HTTPException(status_code=403, detail="use uma chave tenant_app para /v1/guardrail")
    extra = body.additional_provider_specific_params or {}
    req_meta = body.request_data or {}
    body_tenant = (
        extra.get("tenant_id")
        or req_meta.get("user_api_key_team_id")
        or req_meta.get("user_api_key_user_id")
    )
    check_body_tenant(auth, body_tenant)
    extra = body.additional_provider_specific_params or {}
    profile = str(extra.get("profile") or feature_store.get().active_profile or DEFAULT_PROFILE)

    def _record_429(limit_kind: str, guardrail_name: Optional[str] = None) -> None:
        if not auth.tenant_id:
            return
        req_meta = body.request_data or {}
        app_id = str(extra.get("app_id") or req_meta.get("user_api_key_alias") or "default")
        try:
            event_store.record_rate_limited(
                endpoint=endpoint,
                input_type=body.input_type,
                profile=profile,
                tenant_id=auth.tenant_id,
                app_id=app_id,
                limit_kind=limit_kind,
                guardrail=guardrail_name,
            )
        except Exception:  # noqa: BLE001
            _log.exception("failed to record rate limit event")

    try:
        rate_limit_mod.rate_limiter.check_key(auth.rate_identity)
    except HTTPException as exc:
        if exc.status_code == 429:
            _record_429("requests_per_minute")
            raise consumption_error(
                "requests_per_minute",
                "Global requests-per-minute limit exceeded for this API key",
                60,
            ) from exc
        raise
    selected = resolve_requested(body, auth.tenant_id)  # type: ignore[arg-type]
    anomaly_max_chars = builtin_max_chars_for_endpoint(endpoint)
    try:
        check_consumption(
            request,
            body,
            selected,
            rate_identity=auth.rate_identity,
            endpoint=endpoint,
        )
    except HTTPException as exc:
        if exc.status_code == 429 and isinstance(exc.detail, dict):
            _record_429(
                str(exc.detail.get("limit", "requests_per_minute")),
                exc.detail.get("guardrail"),
            )
        raise
    started = time.perf_counter()
    texts = body.texts or []
    meta = _meta_from_request(body, auth)
    response_schema = extra.get("response_schema")

    with LATENCY.time():
        local_selected, external_selected = partition_guardrails(selected)
        local_selected = [g for g in local_selected if g["provider"] != "caju_limits"]
        managed = run_managed(
            local_selected, texts, body.input_type, engine._pii, tenant_id=auth.tenant_id
        )
        if managed.action == "BLOCKED":
            outcome = ScanOutcome(
                action="BLOCKED",
                texts=texts,
                blocked_reason=managed.blocked_reason,
                entity_counts=managed.entity_counts,
                deciding_detector="guardrail",
            )
        else:
            outcome = engine.scan(
                managed.texts,
                input_type=body.input_type,
                profile=profile,
                litellm_call_id=body.litellm_call_id,
                litellm_trace_id=body.litellm_trace_id,
                tenant_id=meta["tenant_id"],
                response_schema=response_schema,
                anomaly_max_chars=anomaly_max_chars,
            )
            if managed.action == "GUARDRAIL_INTERVENED":
                counts = dict(outcome.entity_counts or {})
                for k, v in managed.entity_counts.items():
                    counts[k] = counts.get(k, 0) + v
                outcome.entity_counts = counts
                if outcome.action == "NONE":
                    outcome.action = "GUARDRAIL_INTERVENED"
                    outcome.deciding_detector = "guardrail"
            if outcome.action != "BLOCKED" and external_selected:
                external_managed = run_managed(
                    external_selected,
                    outcome.texts,
                    body.input_type,
                    engine._pii,
                    tenant_id=auth.tenant_id,
                )
                managed = merge_managed_outcomes(managed, external_managed)
                if external_managed.action == "BLOCKED":
                    outcome = ScanOutcome(
                        action="BLOCKED",
                        texts=texts,
                        blocked_reason=external_managed.blocked_reason,
                        entity_counts=managed.entity_counts,
                        deciding_detector="guardrail",
                    )
                elif external_managed.action == "GUARDRAIL_INTERVENED":
                    counts = dict(outcome.entity_counts or {})
                    for k, v in external_managed.entity_counts.items():
                        counts[k] = counts.get(k, 0) + v
                    outcome.entity_counts = counts
                    if external_managed.deciding and external_managed.deciding.enforced:
                        outcome.texts = external_managed.texts
                        if outcome.action == "NONE":
                            outcome.action = "GUARDRAIL_INTERVENED"
                        outcome.deciding_detector = "guardrail"
    REQUESTS_TOTAL.labels(body.input_type, outcome.action).inc()
    latency_ms = (time.perf_counter() - started) * 1000
    try:
        actions = dict(managed.entity_actions or {})
        if not actions and outcome.entity_counts:
            actions = _entity_actions_for_outcome(outcome.action, outcome.entity_counts)
        event_store.record(
            endpoint=endpoint,
            input_type=body.input_type,
            profile=profile,
            action=outcome.action,
            blocked_reason=outcome.blocked_reason if outcome.action == "BLOCKED" else None,
            entity_counts=outcome.entity_counts or {},
            latency_ms=latency_ms,
            tenant_id=meta["tenant_id"],
            app_id=meta["app_id"],
            detector=outcome.deciding_detector,
            guardrail=managed.deciding.name if managed.deciding else None,
            guardrail_hits=managed.hits(),
            entity_actions=actions,
        )
    except Exception:  # noqa: BLE001
        _log.exception("failed to record guardrail event")
    return _response_from_outcome(outcome)


@app.post("/v1/guardrail")
def guardrail(
    body: LiteLLMGuardrailRequest,
    request: Request,
    auth: AuthContext = Depends(_guardrail_api_key_auth),
) -> dict[str, object]:
    """Primary guardrail handler."""
    return _guardrail_response_json(
        _run_guardrail(body, endpoint="/v1/guardrail", request=request, auth=auth)
    )


@app.post("/v1/scan")
def scan_alias(
    body: LiteLLMGuardrailRequest,
    request: Request,
    auth: AuthContext = Depends(_guardrail_api_key_auth),
) -> dict[str, object]:
    return _guardrail_response_json(_run_guardrail(body, endpoint="/v1/scan", request=request, auth=auth))


@app.post("/beta/litellm_basic_guardrail_api")
def litellm_guardrail(
    body: LiteLLMGuardrailRequest,
    request: Request,
    auth: AuthContext = Depends(_guardrail_api_key_auth),
) -> dict[str, object]:
    return _guardrail_response_json(
        _run_guardrail(body, endpoint="/beta/litellm_basic_guardrail_api", request=request, auth=auth)
    )


def main() -> None:
    import uvicorn

    port = int(os.environ.get("PORT", "8765"))
    uvicorn.run("guardrails.app:app", host="0.0.0.0", port=port, log_level="info")


if __name__ == "__main__":
    main()
