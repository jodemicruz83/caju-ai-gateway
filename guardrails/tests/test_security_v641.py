"""v6.4.1 security hardening regression tests."""

from __future__ import annotations

import os
from unittest.mock import patch

import pyotp
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from guardrails.app import app
from guardrails.tenancy.portal_crypto import hash_password
from guardrails.tenancy.portal_security import (
    AuthRateLimiter,
    auth_rate_limiter,
    client_ip,
)
from guardrails.tenancy.store import TenancyStore, tenancy_store
from starlette.requests import Request

ORIGIN = {"Origin": "http://testserver"}
client = TestClient(app)


def _create_user(email: str, password: str, *, mfa_enabled: bool = False) -> dict:
    u = tenancy_store.create_user(
        email=email,
        tenant_id="default",
        role="tenant_admin",
        password_hash=hash_password(password),
    )
    if mfa_enabled:
        import pyotp as _pyotp
        from guardrails.tenancy.portal_crypto import encrypt_totp_secret

        secret = _pyotp.random_base32()
        tenancy_store.upsert_user_totp(u["id"], encrypt_totp_secret(secret))
        tenancy_store.set_user_mfa_enabled(u["id"], True, enrolled_ms=1)
        u["totp_secret"] = secret
    return u


def test_health_minimal_response() -> None:
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json() == {"status": "ok"}


def test_portkey_webhook_unauthenticated_returns_401_not_422() -> None:
    res = client.post("/v1/portkey/webhook", json={})
    assert res.status_code == 401


def test_client_ip_prefers_xff_over_internal_x_real_ip() -> None:
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "headers": [
            (b"x-forwarded-for", b"203.0.113.9, 172.18.0.2"),
            (b"x-real-ip", b"172.18.0.2"),
        ],
        "client": ("172.18.0.2", 12345),
    }
    req = Request(scope)
    with patch.dict(os.environ, {"CAJU_TRUST_PROXY": "true"}):
        assert client_ip(req) == "203.0.113.9"


def test_auth_rate_limit_persists_across_limiter_instances(tmp_path, monkeypatch) -> None:
    db_path = tmp_path / "rate.sqlite"
    store = TenancyStore(db_path)
    monkeypatch.setattr("guardrails.tenancy.store.tenancy_store", store)

    limiter_a = AuthRateLimiter()
    limiter_a.record_failure("1.2.3.4", "user@example.com")
    limiter_a.record_failure("1.2.3.4", "user@example.com")
    limiter_a.record_failure("1.2.3.4", "user@example.com")
    limiter_a.record_failure("1.2.3.4", "user@example.com")
    limiter_a.record_failure("1.2.3.4", "user@example.com")

    limiter_b = AuthRateLimiter()
    with pytest.raises(HTTPException) as exc:
        limiter_b.check_allowed("1.2.3.4", "user@example.com")
    assert exc.value.status_code == 429


def test_login_constant_time_single_argon2_existing_user() -> None:
    auth_rate_limiter.reset()
    email = "timing-exists@example.com"
    pw = "TimingExists123!@#"
    _create_user(email, pw)
    with patch("guardrails.tenancy.auth_api.verify_password", return_value=False) as vp:
        with patch("guardrails.tenancy.auth_api.dummy_password_verify") as dummy:
            res = client.post("/api/auth/login", json={"email": email, "password": "wrong"})
    assert res.status_code == 401
    assert vp.call_count == 1
    dummy.assert_not_called()


def test_login_constant_time_single_argon2_unknown_email() -> None:
    auth_rate_limiter.reset()
    with patch("guardrails.tenancy.auth_api.verify_password") as vp:
        with patch("guardrails.tenancy.auth_api.dummy_password_verify") as dummy:
            res = client.post(
                "/api/auth/login",
                json={"email": "nobody-timing@example.com", "password": "wrong"},
            )
    assert res.status_code == 401
    vp.assert_not_called()
    assert dummy.call_count == 1


def test_mfa_confirm_rate_limited_after_failures() -> None:
    auth_rate_limiter.reset()
    email = "confirm-lock@example.com"
    pw = "ConfirmLock123!@#"
    u = _create_user(email, pw, mfa_enabled=False)
    c = TestClient(app)
    login = c.post("/api/auth/login", json={"email": email, "password": pw})
    csrf = login.json()["csrf_token"]
    c.post("/api/auth/2fa/setup", headers={**ORIGIN, "X-CSRF-Token": csrf})
    hdrs = {**ORIGIN, "X-CSRF-Token": csrf, "Content-Type": "application/json"}
    for _ in range(5):
        bad = c.post("/api/auth/2fa/confirm", headers=hdrs, json={"code": "000000"})
        assert bad.status_code == 401
    locked = c.post("/api/auth/2fa/confirm", headers=hdrs, json={"code": "000000"})
    assert locked.status_code == 429


def test_change_password_rate_limited() -> None:
    auth_rate_limiter.reset()
    email = "pwchange-lock@example.com"
    temp = "TempChange123!@#"
    tenancy_store.create_user(
        email=email,
        tenant_id="default",
        role="tenant_admin",
        password_hash=hash_password(temp),
        must_change_password=True,
    )
    c = TestClient(app)
    login = c.post("/api/auth/login", json={"email": email, "password": temp})
    csrf = login.json()["csrf_token"]
    hdrs = {**ORIGIN, "X-CSRF-Token": csrf, "Content-Type": "application/json"}
    body = {
        "current_password": "wrong",
        "new_password": "NewChange123!@#",
        "confirm_password": "NewChange123!@#",
    }
    for _ in range(5):
        assert c.post("/api/auth/change-password", headers=hdrs, json=body).status_code == 401
    assert c.post("/api/auth/change-password", headers=hdrs, json=body).status_code == 429


def test_recovery_regenerate_rate_limited() -> None:
    auth_rate_limiter.reset()
    email = "regen-lock@example.com"
    temp = "RegenLock123!@#"
    final = "RegenFinal123!@#"
    from guardrails.tenancy.portal_crypto import encrypt_totp_secret

    u = tenancy_store.create_user(
        email=email,
        tenant_id="default",
        role="tenant_admin",
        password_hash=hash_password(temp),
        must_change_password=True,
    )
    secret = pyotp.random_base32()
    tenancy_store.upsert_user_totp(u["id"], encrypt_totp_secret(secret))
    c = TestClient(app)
    c.post("/api/auth/login", json={"email": email, "password": temp})
    me = c.get("/api/auth/me").json()
    csrf = me["csrf_token"]
    c.post(
        "/api/auth/change-password",
        headers={**ORIGIN, "X-CSRF-Token": csrf, "Content-Type": "application/json"},
        json={
            "current_password": temp,
            "new_password": final,
            "confirm_password": final,
        },
    )
    me = c.get("/api/auth/me").json()
    csrf = me["csrf_token"]
    code = pyotp.TOTP(secret).now()
    confirm = c.post(
        "/api/auth/2fa/confirm",
        headers={**ORIGIN, "X-CSRF-Token": csrf, "Content-Type": "application/json"},
        json={"code": code},
    )
    csrf = confirm.json().get("csrf_token", csrf)
    hdrs = {**ORIGIN, "X-CSRF-Token": csrf, "Content-Type": "application/json"}
    bad_body = {"password": "wrong", "totp_code": "000000"}
    for _ in range(5):
        assert (
            c.post("/api/auth/2fa/recovery-codes/regenerate", headers=hdrs, json=bad_body).status_code
            == 401
        )
    assert (
        c.post("/api/auth/2fa/recovery-codes/regenerate", headers=hdrs, json=bad_body).status_code
        == 429
    )


def test_session_and_csrf_rotate_on_mfa_verify() -> None:
    auth_rate_limiter.reset()
    email = "rotate-verify@example.com"
    pw = "RotateVerify123!@#"
    u = _create_user(email, pw, mfa_enabled=True)
    c = TestClient(app)
    login = c.post("/api/auth/login", json={"email": email, "password": pw})
    pre_cookie = c.cookies.get("caju_session")
    pre_csrf = login.json()["csrf_token"]
    verify = c.post(
        "/api/auth/2fa/verify",
        headers={**ORIGIN, "X-CSRF-Token": pre_csrf, "Content-Type": "application/json"},
        json={"code": pyotp.TOTP(u["totp_secret"]).now(), "use_recovery": False},
    )
    assert verify.status_code == 200
    new_csrf = verify.json()["csrf_token"]
    post_cookie = c.cookies.get("caju_session")
    assert pre_cookie != post_cookie
    assert new_csrf != pre_csrf

    stale = TestClient(app)
    stale.cookies.set("caju_session", pre_cookie)
    assert stale.get("/api/auth/me").status_code == 401

    assert (
        c.get("/api/dashboard/overview", headers={**ORIGIN, "X-CSRF-Token": new_csrf}).status_code
        == 200
    )


def test_cli_create_admin_password_stdin_and_env(monkeypatch, tmp_path) -> None:
    from guardrails import cli as cli_mod

    db_path = tmp_path / "cli.sqlite"
    monkeypatch.setattr(cli_mod.tenancy_store, "path", db_path)
    store = TenancyStore(db_path)
    monkeypatch.setattr(cli_mod, "tenancy_store", store)

    argv = [
        "create-admin",
        "--email",
        "stdin-admin@example.com",
        "--role",
        "tenant_admin",
        "--password-stdin",
    ]
    import io
    import sys

    stdin_bak = sys.stdin
    sys.stdin = io.StringIO("StdinPass123!@#\n")
    try:
        cli_mod.main(argv)
    finally:
        sys.stdin = stdin_bak
    assert store.get_user_by_email("stdin-admin@example.com") is not None

    monkeypatch.setenv("CAJU_CLI_PASSWORD", "EnvPass123!@#")
    cli_mod.main(
        [
            "create-admin",
            "--email",
            "env-admin@example.com",
            "--role",
            "tenant_admin",
        ]
    )
    assert store.get_user_by_email("env-admin@example.com") is not None