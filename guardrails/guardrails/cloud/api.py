"""HTTP surface for the hosted control plane."""

from __future__ import annotations

from typing import Any, Literal, Optional

from fastapi import APIRouter, Header, HTTPException, Request
from pydantic import BaseModel, Field

from guardrails.cloud.service import CloudService


class SignupBody(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    email: str = Field(min_length=3, max_length=200)
    residency: Literal["br", "eu", "us"] = "br"
    plan: Literal["community_cloud", "team", "enterprise"] = "community_cloud"


class ScanBody(BaseModel):
    texts: list[str]
    input_type: Literal["request", "response"] = "request"


class ProfileBody(BaseModel):
    profile: Literal["lgpd", "gdpr", "strict"]


class ChatBody(BaseModel):
    model: str = "fake-llm"
    messages: list[dict[str, Any]] = Field(default_factory=list)

    model_config = {"extra": "allow"}


def build_cloud_router(service: CloudService, include_litellm: bool = True) -> APIRouter:
    router = APIRouter()

    def tenant_from(authorization: Optional[str]):
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(status_code=401, detail="missing bearer token")
        raw = authorization.split(" ", 1)[1].strip()
        try:
            return service.authenticate(raw)
        except PermissionError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

    @router.post("/v1/orgs")
    def signup(body: SignupBody) -> dict:
        try:
            return service.signup(body.name, body.email, body.residency, body.plan)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/v1/usage")
    def usage(authorization: Optional[str] = Header(default=None)) -> dict:
        return service.usage(tenant_from(authorization))

    @router.put("/v1/project/profile")
    def set_profile(body: ProfileBody, authorization: Optional[str] = Header(default=None)) -> dict:
        return service.set_profile(tenant_from(authorization), body.profile)

    @router.post("/v1/scan")
    def scan(body: ScanBody, request: Request, authorization: Optional[str] = Header(default=None)) -> dict:
        tenant = tenant_from(authorization)
        try:
            result = service.scan(tenant, body.texts, body.input_type)
        except RuntimeError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        request.state.residency = result["residency"]
        return result

    @router.post("/v1/chat/completions")
    def chat(
        body: ChatBody,
        authorization: Optional[str] = Header(default=None),
        x_caju_upstream_base: Optional[str] = Header(default=None),
        x_caju_upstream_key: Optional[str] = Header(default=None),
    ) -> dict:
        tenant = tenant_from(authorization)
        if not x_caju_upstream_base or not x_caju_upstream_key:
            raise HTTPException(
                status_code=400,
                detail="set X-Caju-Upstream-Base and X-Caju-Upstream-Key (BYOK)",
            )
        try:
            result = service.proxy_chat(
                tenant,
                body.model_dump(),
                x_caju_upstream_base,
                x_caju_upstream_key,
            )
        except RuntimeError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        if result["blocked"]:
            raise HTTPException(
                status_code=400,
                detail={
                    "error": {
                        "message": result["guardrail"].get("blocked_reason") or "guardrail blocked",
                        "type": "guardrail_blocked",
                        "code": result["guardrail"].get("action"),
                    }
                },
            )
        return result["upstream"]

    if include_litellm:

        @router.post("/beta/litellm_basic_guardrail_api")
        def litellm(payload: dict, authorization: Optional[str] = Header(default=None)) -> dict:
            tenant = tenant_from(authorization)
            texts = list(payload.get("texts") or [])
            input_type = payload.get("input_type") or "request"
            if input_type not in ("request", "response"):
                input_type = "request"
            try:
                result = service.scan(tenant, texts, input_type)
            except RuntimeError as exc:
                raise HTTPException(status_code=429, detail=str(exc)) from exc
            return {
                "action": result["action"],
                "blocked_reason": result["blocked_reason"],
                "texts": result["texts"],
                "masked_entity_count": {},
            }

    return router


def attach(app, service: CloudService, include_litellm: bool = True) -> None:
    app.include_router(build_cloud_router(service, include_litellm=include_litellm))
    app.state.cloud = service
