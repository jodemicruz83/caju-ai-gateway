"""Middleware for portal session staging and API cache headers."""

from __future__ import annotations

import json
from typing import Callable, Set

from fastapi import HTTPException
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from guardrails.tenancy.auth import extract_raw_key
from guardrails.tenancy.portal_security import (
    MUTATING_METHODS,
    SESSION_COOKIE,
    hash_session_token,
    require_csrf_for_session,
    validate_origin,
)
from guardrails.tenancy.store import SessionStage, tenancy_store

_STAGE_ALLOW: dict[SessionStage, Set[str]] = {
    "password_change_required": {
        "/api/auth/me",
        "/api/auth/change-password",
        "/api/auth/logout",
    },
    "mfa_setup_required": {
        "/api/auth/me",
        "/api/auth/2fa/setup",
        "/api/auth/2fa/confirm",
        "/api/auth/logout",
    },
    "mfa_pending": {
        "/api/auth/me",
        "/api/auth/2fa/verify",
        "/api/auth/logout",
    },
}


def _path_allowed(stage: SessionStage, path: str) -> bool:
    if stage == "active":
        return True
    allowed = _STAGE_ALLOW.get(stage, set())
    return path in allowed or path.rstrip("/") in allowed


class PortalStageMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        path = request.url.path
        if path.startswith("/api/") and path != "/api/auth/login":
            if not extract_raw_key(request):
                raw = request.cookies.get(SESSION_COOKIE, "").strip()
                if raw:
                    token_hash = hash_session_token(raw)
                    sess = tenancy_store.get_session_by_token_hash(token_hash)
                    if sess and not sess.get("revoked_ms"):
                        stage = sess.get("stage")
                        if stage and stage != "active" and not _path_allowed(stage, path):
                            return Response(
                                status_code=401,
                                content='{"detail":"complete sign-in before accessing this resource"}',
                                media_type="application/json",
                                headers={"Cache-Control": "no-store",
                                },
                            )
                        if request.method in MUTATING_METHODS:
                            try:
                                validate_origin(request)
                                require_csrf_for_session(request, sess.get("csrf_token"))
                            except HTTPException as exc:
                                return Response(
                                    status_code=exc.status_code,
                                    content=json.dumps({"detail": exc.detail}),
                                    media_type="application/json",
                                    headers={"Cache-Control": "no-store"},
                                )
        response = await call_next(request)
        if path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response