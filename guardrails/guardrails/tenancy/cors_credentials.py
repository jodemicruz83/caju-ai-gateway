"""Strip credentialed CORS when Origin is not on the portal allowlist."""

from __future__ import annotations

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from guardrails.tenancy.portal_security import portal_origins


class StripCredentialsOnBadOriginMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        origin = (request.headers.get("origin") or "").strip()
        if not origin:
            return response
        if origin in portal_origins():
            return response
        if response.headers.get("access-control-allow-credentials", "").lower() == "true":
            del response.headers["access-control-allow-credentials"]
        return response