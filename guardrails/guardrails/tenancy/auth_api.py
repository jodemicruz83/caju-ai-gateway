"""Portal login, MFA, and session endpoints."""

from __future__ import annotations

import secrets
import time
from typing import Any, Dict, Literal, Optional

import pyotp
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from guardrails.tenancy.auth import AuthContext, authenticate_request
from guardrails.tenancy.portal_crypto import (
    decrypt_totp_secret,
    dummy_password_verify,
    encrypt_totp_secret,
    generate_recovery_code,
    hash_password,
    verify_password,
)
from guardrails.tenancy.portal_security import (
    ABSOLUTE_SESSION_MS,
    SESSION_COOKIE,
    auth_rate_limiter,
    clear_session_cookie,
    client_ip,
    hash_recovery_code,
    hash_session_token,
    new_csrf_token,
    new_session_token,
    normalize_email,
    normalize_totp_code,
    require_csrf_for_session,
    set_session_cookie,
    validate_origin,
)
from guardrails.tenancy.store import SessionStage, tenancy_store

router = APIRouter(prefix="/api/auth", tags=["auth"])

INVALID_LOGIN = "Invalid email or password."
TOTP_ISSUER = "Caju Guardrails"

AuthOnlyStage = Literal[
    "password_change_required", "mfa_setup_required", "mfa_pending", "active"
]


class LoginBody(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=512)


class PasswordChangeBody(BaseModel):
    current_password: str
    new_password: str = Field(min_length=12, max_length=512)
    confirm_password: str


class TotpCodeBody(BaseModel):
    code: str = Field(min_length=6, max_length=32)


class VerifyBody(BaseModel):
    code: str = Field(min_length=6, max_length=32)
    use_recovery: bool = False


class RegenerateRecoveryBody(BaseModel):
    password: str
    totp_code: str


def _session_from_cookie(request: Request) -> AuthContext:
    cookie = request.cookies.get(SESSION_COOKIE, "").strip()
    if not cookie:
        raise HTTPException(status_code=401, detail="not signed in")
    from guardrails.tenancy.auth import _load_session

    return _load_session(request, cookie)


def _audit(action: str, *, user: Dict[str, Any], ip: str) -> None:
    tenancy_store.audit_portal(
        actor=user["email"],
        tenant_id=user["tenant_id"],
        role=user["role"],
        action=action,
        ip=ip,
    )


def _initial_stage(user: Dict[str, Any]) -> SessionStage:
    if user.get("must_change_password"):
        return "password_change_required"
    if not user.get("mfa_enabled"):
        return "mfa_setup_required"
    return "mfa_pending"


def _elevate_session_to_active(
    response: Response,
    request: Request,
    auth: AuthContext,
) -> Dict[str, Any]:
    raw_token = new_session_token()
    csrf = new_csrf_token()
    tenancy_store.update_session_credentials(
        auth.session_id,  # type: ignore[arg-type]
        token_hash=hash_session_token(raw_token),
        csrf_token=csrf,
        stage="active",
    )
    set_session_cookie(response, request, raw_token)
    return {"stage": "active", "csrf_token": csrf}


def _issue_session(
    response: Response,
    request: Request,
    user: Dict[str, Any],
    stage: SessionStage,
) -> Dict[str, Any]:
    raw_token = new_session_token()
    csrf = new_csrf_token()
    now = int(time.time() * 1000)
    tenancy_store.create_session(
        user_id=user["id"],
        token_hash=hash_session_token(raw_token),
        csrf_token=csrf,
        stage=stage,
        expires_ms=now + ABSOLUTE_SESSION_MS,
        ip=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    set_session_cookie(response, request, raw_token)
    return {"stage": stage, "csrf_token": csrf}


def _me_payload(auth: AuthContext) -> Dict[str, Any]:
    tenant_name = None
    if auth.tenant_id:
        t = tenancy_store.get_tenant(auth.tenant_id)
        tenant_name = t["name"] if t else auth.tenant_id
    return {
        "user_id": auth.user_id,
        "email": auth.email,
        "role": auth.role,
        "tenant_id": auth.tenant_id,
        "tenant_name": tenant_name,
        "stage": auth.session_stage,
        "csrf_token": auth.csrf_token,
        "mfa_enabled": bool(
            auth.user_id
            and (tenancy_store.get_user(auth.user_id) or {}).get("mfa_enabled")
        ),
    }


def _totp_matched_step(secret: str, code: str) -> Optional[int]:
    totp = pyotp.TOTP(secret)
    normalized = normalize_totp_code(code)
    now = int(time.time())
    for offset in (-1, 0, 1):
        step = now // 30 + offset
        if totp.verify(normalized, for_time=step * 30, valid_window=0):
            return step
    return None


def _verify_totp(user_id: str, code: str) -> bool:
    row = tenancy_store.get_user_totp(user_id)
    if not row:
        return False
    secret = decrypt_totp_secret(row["secret_ciphertext"])
    step_used = _totp_matched_step(secret, code)
    if step_used is None:
        return False
    last = row.get("last_used_step")
    if last is not None and step_used <= int(last):
        return False
    return tenancy_store.update_totp_last_step(user_id, step_used)


def require_active_session(auth: AuthContext) -> None:
    if auth.session_stage != "active":
        raise HTTPException(status_code=401, detail="complete sign-in before accessing this resource")


@router.post("/login")
def login(body: LoginBody, request: Request, response: Response) -> Dict[str, Any]:
    ip = client_ip(request)
    email = normalize_email(body.email)
    auth_rate_limiter.check_allowed(ip, email)
    user = tenancy_store.get_user_by_email(email)
    ok = False
    if user and not user.get("disabled"):
        ok = verify_password(user["password_hash"], body.password)
    if not ok:
        if not user or user.get("disabled"):
            dummy_password_verify()
        auth_rate_limiter.record_failure(ip, email)
        if user:
            _audit("login_failed", user=user, ip=ip)
        else:
            tenancy_store.audit_portal(
                actor=email,
                tenant_id=None,
                role="unknown",
                action="login_failed",
                ip=ip,
            )
        raise HTTPException(status_code=401, detail=INVALID_LOGIN)
    auth_rate_limiter.clear(ip, email)
    stage = _initial_stage(user)
    meta = _issue_session(response, request, user, stage)
    _audit("login_success", user=user, ip=ip)
    return {**_me_payload_from_user(user, stage, meta["csrf_token"])}


def _me_payload_from_user(user: Dict[str, Any], stage: str, csrf: str) -> Dict[str, Any]:
    tenant_name = None
    if user.get("tenant_id"):
        t = tenancy_store.get_tenant(user["tenant_id"])
        tenant_name = t["name"] if t else user["tenant_id"]
    return {
        "email": user["email"],
        "user_id": user["id"],
        "role": user["role"],
        "tenant_id": user["tenant_id"],
        "tenant_name": tenant_name,
        "stage": stage,
        "csrf_token": csrf,
        "mfa_enabled": bool(user.get("mfa_enabled")),
    }


@router.get("/me")
def me(request: Request) -> Dict[str, Any]:
    auth = _session_from_cookie(request)
    return _me_payload(auth)


@router.post("/change-password")
def change_password(body: PasswordChangeBody, request: Request) -> Dict[str, Any]:
    auth = _session_from_cookie(request)
    if auth.session_stage not in ("password_change_required", "active"):
        raise HTTPException(status_code=400, detail="password change is not available")
    validate_origin(request)
    require_csrf_for_session(request, auth.csrf_token)
    if body.new_password != body.confirm_password:
        raise HTTPException(status_code=400, detail="passwords do not match")
    user = tenancy_store.get_user(auth.user_id)  # type: ignore[arg-type]
    ip = client_ip(request)
    identity = user["email"] if user else (auth.email or "unknown")
    auth_rate_limiter.check_allowed(ip, identity)
    if not user or not verify_password(user["password_hash"], body.current_password):
        auth_rate_limiter.record_failure(ip, identity)
        raise HTTPException(status_code=401, detail=INVALID_LOGIN)
    auth_rate_limiter.clear(ip, identity)
    if auth.session_stage == "active":
        if verify_password(user["password_hash"], body.new_password):
            raise HTTPException(status_code=400, detail="new password must differ from current password")
        tenancy_store.update_user_password(
            user["id"], hash_password(body.new_password), clear_must_change=False
        )
        _audit("password_changed", user=user, ip=ip)
        return {"ok": True}
    tenancy_store.update_user_password(
        user["id"], hash_password(body.new_password), clear_must_change=True
    )
    user = tenancy_store.get_user(user["id"])  # type: ignore[assignment]
    next_stage: SessionStage = (
        "mfa_setup_required" if not user.get("mfa_enabled") else "mfa_pending"
    )
    tenancy_store.update_session_stage(auth.session_id, next_stage)  # type: ignore[arg-type]
    return {"stage": next_stage, "mfa_enabled": bool(user.get("mfa_enabled"))}


@router.post("/2fa/setup")
def mfa_setup(request: Request) -> Dict[str, Any]:
    auth = _session_from_cookie(request)
    if auth.session_stage != "mfa_setup_required":
        raise HTTPException(status_code=400, detail="two-factor setup is not required")
    validate_origin(request)
    require_csrf_for_session(request, auth.csrf_token)
    user = tenancy_store.get_user(auth.user_id)  # type: ignore[arg-type]
    secret = pyotp.random_base32()
    tenancy_store.upsert_user_totp(user["id"], encrypt_totp_secret(secret))
    uri = pyotp.TOTP(secret).provisioning_uri(name=user["email"], issuer_name=TOTP_ISSUER)
    grouped = " ".join(secret[i : i + 4] for i in range(0, len(secret), 4))
    return {"otpauth_uri": uri, "secret": secret, "secret_grouped": grouped}


@router.post("/2fa/confirm")
def mfa_confirm(body: TotpCodeBody, request: Request, response: Response) -> Dict[str, Any]:
    auth = _session_from_cookie(request)
    if auth.session_stage != "mfa_setup_required":
        raise HTTPException(status_code=400, detail="two-factor setup is not required")
    validate_origin(request)
    require_csrf_for_session(request, auth.csrf_token)
    user = tenancy_store.get_user(auth.user_id)  # type: ignore[arg-type]
    ip = client_ip(request)
    auth_rate_limiter.check_allowed(ip, user["id"])
    if not _verify_totp(user["id"], body.code):
        auth_rate_limiter.record_failure(ip, user["id"])
        _audit("mfa_failed", user=user, ip=ip)
        raise HTTPException(status_code=401, detail="Invalid authentication code.")
    auth_rate_limiter.clear(ip, user["id"])
    now = int(time.time() * 1000)
    tenancy_store.set_user_mfa_enabled(user["id"], True, enrolled_ms=now)
    codes = [generate_recovery_code() for _ in range(10)]
    tenancy_store.insert_recovery_codes(user["id"], [hash_recovery_code(c) for c in codes])
    elevated = _elevate_session_to_active(response, request, auth)
    _audit("mfa_enrolled", user=user, ip=ip)
    return {"recovery_codes": codes, **elevated}


@router.post("/2fa/verify")
def mfa_verify(body: VerifyBody, request: Request, response: Response) -> Dict[str, Any]:
    auth = _session_from_cookie(request)
    if auth.session_stage != "mfa_pending":
        raise HTTPException(status_code=400, detail="two-factor verification is not required")
    validate_origin(request)
    require_csrf_for_session(request, auth.csrf_token)
    user = tenancy_store.get_user(auth.user_id)  # type: ignore[arg-type]
    ip = client_ip(request)
    auth_rate_limiter.check_allowed(ip, user["id"])
    ok = False
    if body.use_recovery:
        h = hash_recovery_code(body.code)
        ok = tenancy_store.consume_recovery_code(user["id"], h)
        if ok:
            _audit("mfa_recovery_code_used", user=user, ip=ip)
    else:
        ok = _verify_totp(user["id"], body.code)
    if not ok:
        auth_rate_limiter.record_failure(ip, user["id"])
        _audit("mfa_failed", user=user, ip=ip)
        raise HTTPException(status_code=401, detail="Invalid authentication code.")
    auth_rate_limiter.clear(ip, user["id"])
    elevated = _elevate_session_to_active(response, request, auth)
    _audit("mfa_verified", user=user, ip=ip)
    return elevated


@router.post("/2fa/recovery-codes/regenerate")
def regenerate_recovery(body: RegenerateRecoveryBody, request: Request) -> Dict[str, Any]:
    auth = _session_from_cookie(request)
    require_active_session(auth)
    validate_origin(request)
    require_csrf_for_session(request, auth.csrf_token)
    user = tenancy_store.get_user(auth.user_id)  # type: ignore[arg-type]
    ip = client_ip(request)
    auth_rate_limiter.check_allowed(ip, user["id"])
    if not verify_password(user["password_hash"], body.password):
        auth_rate_limiter.record_failure(ip, user["id"])
        raise HTTPException(status_code=401, detail=INVALID_LOGIN)
    if not _verify_totp(user["id"], body.totp_code):
        auth_rate_limiter.record_failure(ip, user["id"])
        raise HTTPException(status_code=401, detail="Invalid authentication code.")
    auth_rate_limiter.clear(ip, user["id"])
    codes = [generate_recovery_code() for _ in range(10)]
    tenancy_store.insert_recovery_codes(user["id"], [hash_recovery_code(c) for c in codes])
    return {"recovery_codes": codes}


@router.post("/logout")
def logout(request: Request, response: Response) -> Dict[str, bool]:
    auth = _session_from_cookie(request)
    validate_origin(request)
    require_csrf_for_session(request, auth.csrf_token)
    user = tenancy_store.get_user(auth.user_id)  # type: ignore[arg-type]
    if user:
        _audit("logout", user=user, ip=client_ip(request))
    tenancy_store.revoke_session(auth.session_id)  # type: ignore[arg-type]
    clear_session_cookie(response, request)
    return {"ok": True}