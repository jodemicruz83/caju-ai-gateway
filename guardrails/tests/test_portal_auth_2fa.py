"""Portal login, mandatory TOTP 2FA, and session security (v6.4 / H19)."""

from __future__ import annotations

import concurrent.futures
import time
from typing import Any, Dict, Tuple

import pyotp
import pytest
from fastapi.testclient import TestClient

from guardrails.app import app
from guardrails.tenancy.portal_crypto import (
    decrypt_totp_secret,
    encrypt_totp_secret,
    hash_password,
)
from guardrails.tenancy.portal_security import (
    ABSOLUTE_SESSION_MS,
    IDLE_SESSION_MS,
    auth_rate_limiter,
    hash_recovery_code,
    hash_session_token,
)
from guardrails.tenancy.store import tenancy_store

client = TestClient(app)
ORIGIN = {"Origin": "http://testserver"}


def _audit_actions() -> list[str]:
    return [r["action"] for r in tenancy_store.list_audit(limit=200)]


def _create_user(
    email: str,
    password: str,
    *,
    role: str = "tenant_admin",
    must_change_password: bool = False,
    mfa_enabled: bool = False,
    tenant_id: str = "default",
) -> Dict[str, Any]:
    u = tenancy_store.create_user(
        email=email,
        tenant_id=tenant_id,
        role=role,  # type: ignore[arg-type]
        password_hash=hash_password(password),
        must_change_password=must_change_password,
    )
    if mfa_enabled:
        secret = pyotp.random_base32()
        tenancy_store.upsert_user_totp(u["id"], encrypt_totp_secret(secret))
        tenancy_store.set_user_mfa_enabled(u["id"], True, enrolled_ms=int(time.time() * 1000))
        u["totp_secret"] = secret
    return u


def _login(email: str, password: str) -> Tuple[TestClient, Dict[str, Any]]:
    auth_rate_limiter.reset()
    c = TestClient(app)
    res = c.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    return c, res.json()


def _csrf_headers(c: TestClient, data: Dict[str, Any] | None = None) -> Dict[str, str]:
    if data and data.get("csrf_token"):
        token = data["csrf_token"]
    else:
        me = c.get("/api/auth/me")
        assert me.status_code == 200
        token = me.json()["csrf_token"]
    return {**ORIGIN, "X-CSRF-Token": token}


def _complete_bootstrap(email: str, temp_password: str, new_password: str) -> Tuple[TestClient, str, list[str]]:
    c, body = _login(email, temp_password)
    hdrs = {**_csrf_headers(c, body), "Content-Type": "application/json"}
    r = c.post(
        "/api/auth/change-password",
        headers=hdrs,
        json={
            "current_password": temp_password,
            "new_password": new_password,
            "confirm_password": new_password,
        },
    )
    assert r.status_code == 200, r.text
    setup = c.post("/api/auth/2fa/setup", headers=_csrf_headers(c))
    assert setup.status_code == 200, setup.text
    secret = setup.json()["secret"]
    code = pyotp.TOTP(secret).now()
    confirm = c.post(
        "/api/auth/2fa/confirm",
        headers={**_csrf_headers(c), "Content-Type": "application/json"},
        json={"code": code},
    )
    assert confirm.status_code == 200, confirm.text
    codes = confirm.json()["recovery_codes"]
    assert len(codes) == 10
    return c, secret, codes


def test_active_session_voluntary_password_change() -> None:
    auth_rate_limiter.reset()
    email = "voluntary-pw@example.com"
    pw = "Voluntary123!@#"
    new_pw = "VoluntaryNew456!@#"
    u = _create_user(email, pw, must_change_password=False, mfa_enabled=True)
    secret = u["totp_secret"]
    c, body = _login(email, pw)
    assert body["stage"] == "mfa_pending"
    verify = c.post(
        "/api/auth/2fa/verify",
        headers={**_csrf_headers(c, body), "Content-Type": "application/json"},
        json={"code": pyotp.TOTP(secret).now(), "use_recovery": False},
    )
    assert verify.status_code == 200, verify.text
    hdrs = {**_csrf_headers(c), "Content-Type": "application/json"}
    bad = c.post(
        "/api/auth/change-password",
        headers=hdrs,
        json={
            "current_password": "wrong",
            "new_password": new_pw,
            "confirm_password": new_pw,
        },
    )
    assert bad.status_code == 401
    same = c.post(
        "/api/auth/change-password",
        headers=hdrs,
        json={
            "current_password": pw,
            "new_password": pw,
            "confirm_password": pw,
        },
    )
    assert same.status_code == 400
    ok = c.post(
        "/api/auth/change-password",
        headers=hdrs,
        json={
            "current_password": pw,
            "new_password": new_pw,
            "confirm_password": new_pw,
        },
    )
    assert ok.status_code == 200, ok.text
    assert ok.json().get("ok") is True
    assert "password_changed" in _audit_actions()
    c2 = TestClient(app)
    assert c2.post("/api/auth/login", json={"email": email, "password": new_pw}).status_code == 200


def test_bootstrap_password_change_mfa_active() -> None:
    auth_rate_limiter.reset()
    email = "bootstrap@example.com"
    temp = "TempPass123!@#"
    final = "FinalPass123!@#"
    _create_user(email, temp, must_change_password=True)
    c, secret, _codes = _complete_bootstrap(email, temp, final)
    me = c.get("/api/auth/me")
    assert me.json()["stage"] == "active"
    dash = c.get("/api/dashboard/overview")
    assert dash.status_code == 200


def test_pre_mfa_and_password_sessions_blocked() -> None:
    auth_rate_limiter.reset()
    email = "blocked@example.com"
    pw = "BlockedPass123!@#"
    _create_user(email, pw, must_change_password=True)
    c, _ = _login(email, pw)
    for path in (
        "/api/dashboard/overview",
        "/api/catalog",
        "/api/agents",
        "/api/connectors",
        "/api/gateway/config",
    ):
        res = c.get(path)
        assert res.status_code in (401, 403), path
    c.post(
        "/api/auth/change-password",
        headers={**_csrf_headers(c), "Content-Type": "application/json"},
        json={
            "current_password": pw,
            "new_password": "NewBlocked123!@#",
            "confirm_password": "NewBlocked123!@#",
        },
    )
    assert c.get("/api/dashboard/overview").status_code == 401


def test_cookie_secure_and_cache_control() -> None:
    auth_rate_limiter.reset()
    email = "cookie@example.com"
    pw = "CookiePass123!@#"
    _create_user(email, pw, mfa_enabled=True)
    secret = tenancy_store.get_user_totp(tenancy_store.get_user_by_email(email)["id"])  # type: ignore[index]
    sec = decrypt_totp_secret(secret["secret_ciphertext"])  # type: ignore[arg-type]
    probe = TestClient(app)
    res = probe.post(
        "/api/auth/login",
        json={"email": email, "password": pw},
        headers={"X-Forwarded-Proto": "https"},
    )
    assert res.status_code == 200
    set_cookie = res.headers.get("set-cookie", "")
    assert "HttpOnly" in set_cookie
    assert "samesite=lax" in set_cookie.lower()
    assert "secure" in set_cookie.lower()
    c, login_body = _login(email, pw)
    verify = c.post(
        "/api/auth/2fa/verify",
        headers={**_csrf_headers(c, login_body), "Content-Type": "application/json"},
        json={"code": pyotp.TOTP(sec).now(), "use_recovery": False},
    )
    assert verify.status_code == 200
    overview = c.get("/api/dashboard/overview")
    assert overview.headers.get("cache-control") == "no-store"


def test_totp_normalization_window_and_replay() -> None:
    auth_rate_limiter.reset()
    email = "totp@example.com"
    pw = "TotpPass123!@#"
    u = _create_user(email, pw, mfa_enabled=True)
    secret = u["totp_secret"]
    c, _ = _login(email, pw)
    hdrs = {**_csrf_headers(c), "Content-Type": "application/json"}
    code = pyotp.TOTP(secret).now()
    spaced = f"{code[:3]} {code[3:]}"
    ok = c.post("/api/auth/2fa/verify", headers=hdrs, json={"code": spaced, "use_recovery": False})
    assert ok.status_code == 200
    c2, _ = _login(email, pw)
    replay = c2.post(
        "/api/auth/2fa/verify",
        headers={**_csrf_headers(c2), "Content-Type": "application/json"},
        json={"code": code, "use_recovery": False},
    )
    assert replay.status_code == 401


def test_login_lockout_and_ip_isolation() -> None:
    auth_rate_limiter.reset()
    email = "lock@example.com"
    pw = "LockPass123!@#"
    _create_user(email, pw)
    for _ in range(5):
        r = client.post(
            "/api/auth/login",
            json={"email": email, "password": "wrong"},
            headers={"X-Forwarded-For": "203.0.113.10"},
        )
        assert r.status_code == 401
    locked = client.post(
        "/api/auth/login",
        json={"email": email, "password": pw},
        headers={"X-Forwarded-For": "203.0.113.10"},
    )
    assert locked.status_code == 429
    other_ip = client.post(
        "/api/auth/login",
        json={"email": email, "password": pw},
        headers={"X-Forwarded-For": "203.0.113.11"},
    )
    assert other_ip.status_code == 200
    ghost = client.post(
        "/api/auth/login",
        json={"email": "nobody@example.com", "password": "nope"},
        headers={"X-Forwarded-For": "203.0.113.12"},
    )
    assert ghost.json()["detail"] == "Invalid email or password."


def test_recovery_code_single_use_and_regenerate() -> None:
    auth_rate_limiter.reset()
    email = "recovery@example.com"
    temp = "RecvPass123!@#"
    final = "RecvFinal123!@#"
    _create_user(email, temp, must_change_password=True)
    c, secret, codes = _complete_bootstrap(email, temp, final)
    old = codes[0]
    c3, _ = _login(email, final)
    use = c3.post(
        "/api/auth/2fa/verify",
        headers={**_csrf_headers(c3), "Content-Type": "application/json"},
        json={"code": old, "use_recovery": True},
    )
    assert use.status_code == 200
    c4, _ = _login(email, final)
    again = c4.post(
        "/api/auth/2fa/verify",
        headers={**_csrf_headers(c4), "Content-Type": "application/json"},
        json={"code": old, "use_recovery": True},
    )
    assert again.status_code == 401
    user = tenancy_store.get_user_by_email(email)
    assert user
    with tenancy_store._lock, tenancy_store._connect() as conn:  # noqa: SLF001
        conn.execute("UPDATE user_totp SET last_used_step = NULL WHERE user_id = ?", (user["id"],))
    regen = c.post(
        "/api/auth/2fa/recovery-codes/regenerate",
        headers={**_csrf_headers(c), "Content-Type": "application/json"},
        json={"password": final, "totp_code": pyotp.TOTP(secret).now()},
    )
    assert regen.status_code == 200, regen.text
    assert len(regen.json()["recovery_codes"]) == 10


def test_recovery_concurrent_single_winner() -> None:
    auth_rate_limiter.reset()
    email = "race@example.com"
    temp = "RacePass123!@#"
    final = "RaceFinal123!@#"
    _create_user(email, temp, must_change_password=True)
    c, _secret, codes = _complete_bootstrap(email, temp, final)
    code = codes[1]
    user = tenancy_store.get_user_by_email(email)
    assert user

    def attempt() -> bool:
        tc = TestClient(app)
        tc.post("/api/auth/login", json={"email": email, "password": final})
        me = tc.get("/api/auth/me").json()
        res = tc.post(
            "/api/auth/2fa/verify",
            headers={**ORIGIN, "X-CSRF-Token": me["csrf_token"], "Content-Type": "application/json"},
            json={"code": code, "use_recovery": True},
        )
        return res.status_code == 200

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: attempt(), range(2)))
    assert results.count(True) == 1


def test_platform_admin_resets_tenant_2fa(platform_headers: dict[str, str]) -> None:
    auth_rate_limiter.reset()
    email = "tenant2fa@example.com"
    pw = "Tenant2fa123!@#"
    u = _create_user(email, pw, mfa_enabled=True)
    c, _ = _login(email, pw)
    code = pyotp.TOTP(u["totp_secret"]).now()
    c.post(
        "/api/auth/2fa/verify",
        headers={**_csrf_headers(c), "Content-Type": "application/json"},
        json={"code": code, "use_recovery": False},
    )
    assert c.get("/api/dashboard/overview").status_code == 200
    reset = client.post(
        f"/api/platform/users/{u['id']}/reset-2fa",
        headers={**platform_headers, **ORIGIN},
    )
    assert reset.status_code == 200
    assert c.get("/api/dashboard/overview").status_code == 401
    c2, _ = _login(email, pw)
    assert c2.get("/api/auth/me").json()["stage"] == "mfa_setup_required"
    other = _create_user("other-admin@example.com", "OtherAdmin123!@#", mfa_enabled=True)
    ta_c, ta_body = _login("other-admin@example.com", "OtherAdmin123!@#")
    ta_c.post(
        "/api/auth/2fa/verify",
        headers={**_csrf_headers(ta_c, ta_body), "Content-Type": "application/json"},
        json={"code": pyotp.TOTP(other["totp_secret"]).now(), "use_recovery": False},
    )
    denied = ta_c.post(
        f"/api/platform/users/{u['id']}/reset-2fa",
        headers=_csrf_headers(ta_c),
    )
    assert denied.status_code == 403


def test_csrf_required_on_logout() -> None:
    auth_rate_limiter.reset()
    email = "csrf@example.com"
    pw = "CsrfPass123!@#"
    _create_user(email, pw)
    c, body = _login(email, pw)
    bad = c.post("/api/auth/logout", headers=ORIGIN)
    assert bad.status_code == 403
    ok = c.post("/api/auth/logout", headers=_csrf_headers(c, body))
    assert ok.status_code == 200


def test_logout_idle_and_absolute_expiry() -> None:
    auth_rate_limiter.reset()
    email = "expire@example.com"
    pw = "ExpirePass123!@#"
    u = _create_user(email, pw)
    c, body = _login(email, pw)
    sess_cookie = c.cookies.get("caju_session")
    assert sess_cookie
    token_hash = hash_session_token(sess_cookie)
    sess = tenancy_store.get_session_by_token_hash(token_hash)
    assert sess
    tenancy_store.revoke_session(sess["id"])
    assert c.get("/api/auth/me").status_code == 401
    c2, _ = _login(email, pw)
    sess2 = tenancy_store.get_session_by_token_hash(
        hash_session_token(c2.cookies.get("caju_session"))
    )
    assert sess2
    import sqlite3

    old_idle = int(time.time() * 1000) - IDLE_SESSION_MS - 1000
    with tenancy_store._lock, tenancy_store._connect() as conn:  # noqa: SLF001
        conn.execute(
            "UPDATE sessions SET last_seen_ms = ?, revoked_ms = NULL WHERE id = ?",
            (old_idle, sess2["id"]),
        )
    assert c2.get("/api/auth/me").status_code == 401
    c3, _ = _login(email, pw)
    sess3 = tenancy_store.get_session_by_token_hash(
        hash_session_token(c3.cookies.get("caju_session"))
    )
    expired_abs = int(time.time() * 1000) - ABSOLUTE_SESSION_MS - 1000
    with tenancy_store._lock, tenancy_store._connect() as conn:  # noqa: SLF001
        conn.execute(
            "UPDATE sessions SET expires_ms = ? WHERE id = ?",
            (expired_abs, sess3["id"]),
        )
    assert c3.get("/api/auth/me").status_code == 401


def test_tenant_isolation_and_scan_regression(tenant_app_key: str, platform_headers: dict[str, str]) -> None:
    auth_rate_limiter.reset()
    email = "tenantiso@example.com"
    pw = "TenantIso123!@#"
    u = _create_user(email, pw, tenant_id="default", mfa_enabled=True)
    c, _ = _login(email, pw)
    c.post(
        "/api/auth/2fa/verify",
        headers={**_csrf_headers(c), "Content-Type": "application/json"},
        json={"code": pyotp.TOTP(u["totp_secret"]).now(), "use_recovery": False},
    )
    assert c.get("/api/dashboard/overview").status_code == 200
    assert client.get("/api/dashboard/overview", headers={"X-Api-Key": tenant_app_key}).status_code == 403
    scan = client.post(
        "/v1/guardrail",
        headers={"X-Api-Key": tenant_app_key},
        json={"texts": ["hello"], "input_type": "request"},
    )
    assert scan.status_code == 200


def test_audit_events_recorded() -> None:
    auth_rate_limiter.reset()
    email = "audit@example.com"
    temp = "AuditPass123!@#"
    final = "AuditFinal123!@#"
    _create_user(email, temp, must_change_password=True)
    client.post("/api/auth/login", json={"email": email, "password": "bad"})
    c, _secret, codes = _complete_bootstrap(email, temp, final)
    c4, _ = _login(email, final)
    c4.post(
        "/api/auth/2fa/verify",
        headers={**_csrf_headers(c4), "Content-Type": "application/json"},
        json={"code": "000000", "use_recovery": False},
    )
    c5, _ = _login(email, final)
    c5.post(
        "/api/auth/2fa/verify",
        headers={**_csrf_headers(c5), "Content-Type": "application/json"},
        json={"code": codes[0], "use_recovery": True},
    )
    c5.post("/api/auth/logout", headers=_csrf_headers(c5))
    u = tenancy_store.get_user_by_email(email)
    assert u
    client.post(
        f"/api/platform/users/{u['id']}/reset-2fa",
        headers={"Authorization": "Bearer caju_test_bootstrap_admin_key_unit", **ORIGIN},
    )
    needed = {
        "login_success",
        "login_failed",
        "mfa_enrolled",
        "mfa_verified",
        "mfa_failed",
        "mfa_recovery_code_used",
        "mfa_reset",
        "logout",
    }
    actions = set(_audit_actions())
    assert needed.issubset(actions)