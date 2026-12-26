"""Portal auth: client IP, CSRF, cookies, origin checks, auth rate limits."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import logging
import os
import secrets
from typing import Optional, Set
from urllib.parse import urlparse

from fastapi import HTTPException, Request, Response

from guardrails.tenancy.store import _pepper

_log = logging.getLogger("guardrails.portal_auth")

SESSION_COOKIE = "caju_session"
ABSOLUTE_SESSION_MS = 8 * 60 * 60 * 1000
IDLE_SESSION_MS = 30 * 60 * 1000
AUTH_LOCKOUT_ATTEMPTS = 5
AUTH_LOCKOUT_WINDOW_SEC = 15 * 60

MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def trust_proxy() -> bool:
    raw = os.environ.get("CAJU_TRUST_PROXY", "true").strip().lower()
    return raw not in ("0", "false", "no", "off")


def cookie_secure(request: Request) -> bool:
    if os.environ.get("CAJU_COOKIE_SECURE", "").strip().lower() in ("1", "true", "yes"):
        return True
    scheme = request.headers.get("x-forwarded-proto", request.url.scheme).split(",")[0].strip().lower()
    return scheme == "https"


def _is_trusted_proxy_hop(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_loopback or addr.is_private or addr.is_link_local:
        return True
    return False


def _client_ip_from_forwarded(xff: str) -> Optional[str]:
    parts = [p.strip() for p in xff.split(",") if p.strip()]
    if not parts:
        return None
    for hop in reversed(parts):
        if not _is_trusted_proxy_hop(hop):
            return hop
    return parts[0]


def client_ip(request: Request) -> str:
    if trust_proxy():
        xff = request.headers.get("x-forwarded-for", "").strip()
        if xff:
            resolved = _client_ip_from_forwarded(xff)
            if resolved:
                return resolved
        real = request.headers.get("x-real-ip", "").strip()
        if real and not _is_trusted_proxy_hop(real):
            return real
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def portal_origins() -> Set[str]:
    raw = os.environ.get(
        "CAJU_PORTAL_ORIGIN",
        "http://localhost:8080,http://localhost:5173,http://localhost:3000",
    )
    return {o.strip() for o in raw.split(",") if o.strip()}


def validate_origin(request: Request) -> None:
    origin = request.headers.get("origin", "").strip()
    if not origin:
        referer = request.headers.get("referer", "").strip()
        if referer:
            parsed = urlparse(referer)
            origin = f"{parsed.scheme}://{parsed.netloc}"
    if not origin:
        return
    allowed = portal_origins()
    if origin not in allowed:
        raise HTTPException(status_code=403, detail="origin not allowed")


def hash_session_token(raw: str) -> str:
    return hmac.new(_pepper().encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).hexdigest()


def new_session_token() -> str:
    return secrets.token_urlsafe(32)


def new_csrf_token() -> str:
    return secrets.token_urlsafe(24)


def hash_recovery_code(raw: str) -> str:
    normalized = raw.replace("-", "").replace(" ", "").upper()
    return hmac.new(_pepper().encode("utf-8"), normalized.encode("utf-8"), hashlib.sha256).hexdigest()


def set_session_cookie(response: Response, request: Request, token: str) -> None:
    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        httponly=True,
        samesite="lax",
        path="/",
        secure=cookie_secure(request),
        max_age=ABSOLUTE_SESSION_MS // 1000,
    )


def clear_session_cookie(response: Response, request: Request) -> None:
    response.delete_cookie(
        key=SESSION_COOKIE,
        path="/",
        secure=cookie_secure(request),
        httponly=True,
        samesite="lax",
    )


class AuthRateLimiter:
    """5 failures per 15 minutes keyed by ip + identity (email or user_id). Persisted in SQLite."""

    def reset(self) -> None:
        from guardrails.tenancy.store import tenancy_store

        tenancy_store.auth_rate_reset_all()

    def _key(self, ip: str, identity: str) -> str:
        norm = identity.strip().lower()
        return f"{ip}:{norm}"

    def check_allowed(self, ip: str, identity: str) -> None:
        from guardrails.tenancy.store import tenancy_store

        k = self._key(ip, identity)
        count = tenancy_store.auth_rate_count(k, window_sec=AUTH_LOCKOUT_WINDOW_SEC)
        if count >= AUTH_LOCKOUT_ATTEMPTS:
            raise HTTPException(
                status_code=429,
                detail="Too many sign-in attempts. Please wait 15 minutes before trying again.",
            )

    def record_failure(self, ip: str, identity: str) -> None:
        from guardrails.tenancy.store import tenancy_store

        k = self._key(ip, identity)
        tenancy_store.auth_rate_record_failure(k, window_sec=AUTH_LOCKOUT_WINDOW_SEC)

    def clear(self, ip: str, identity: str) -> None:
        from guardrails.tenancy.store import tenancy_store

        k = self._key(ip, identity)
        tenancy_store.auth_rate_clear(k)


auth_rate_limiter = AuthRateLimiter()


def require_csrf_for_session(request: Request, csrf_expected: Optional[str]) -> None:
    if request.method not in MUTATING_METHODS:
        return
    token = request.headers.get("x-csrf-token", "").strip()
    if not csrf_expected or not token or not secrets.compare_digest(token, csrf_expected):
        raise HTTPException(status_code=403, detail="invalid or missing CSRF token")


def normalize_email(email: str) -> str:
    return email.strip().lower()


def normalize_totp_code(code: str) -> str:
    return code.replace(" ", "").replace("-", "")