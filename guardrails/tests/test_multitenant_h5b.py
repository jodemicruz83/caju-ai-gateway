"""H5b mandatory multi-tenant isolation tests (spec guardrails-v6.1-multitenant.md)."""

from __future__ import annotations

import json
import sqlite3
import tempfile
from pathlib import Path

import pytest
import yaml

from guardrails.managed.store import GuardrailStore, guardrail_store
from guardrails.tenancy.store import tenancy_store, validate_key_pepper_for_runtime
from tests.conftest import auth_headers, client, x_api_key_headers

_PROTECTED_ROUTES = [
    ("GET", "/api/guardrails", None),
    ("GET", "/api/guardrails/export", None),
    ("GET", "/api/monitoring/events", None),
    ("POST", "/v1/guardrail", {"texts": ["oi"]}),
]


def _tenant(name: str, platform_headers: dict[str, str]) -> tuple[str, dict[str, str], dict[str, str]]:
    import uuid

    unique = f"{name}-{uuid.uuid4().hex[:8]}"
    t = client.post("/api/platform/tenants", json={"name": unique}, headers=platform_headers)
    assert t.status_code == 201, t.text
    tid = t.json()["id"]
    admin = client.post(
        f"/api/platform/tenants/{tid}/keys",
        json={"role": "tenant_admin"},
        headers=platform_headers,
    )
    appk = client.post(
        f"/api/platform/tenants/{tid}/keys",
        json={"role": "tenant_app"},
        headers=platform_headers,
    )
    assert admin.status_code == 201 and appk.status_code == 201
    return tid, auth_headers(admin.json()["api_key"]), auth_headers(appk.json()["api_key"])


def _gr(headers: dict[str, str], name: str, **cfg) -> dict:
    body = {
        "name": name,
        "provider": "caju_content_filter",
        "mode": "pre_call",
        "config": cfg or {"words": [{"word": "azul", "action": "BLOCK"}]},
    }
    r = client.post("/api/guardrails", json=body, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


@pytest.fixture
def ab(platform_headers: dict[str, str]):
    a_id, a_admin, a_app = _tenant("Tenant A", platform_headers)
    b_id, b_admin, b_app = _tenant("Tenant B", platform_headers)
    ga = _gr(a_admin, "mesmo-nome", words=[{"word": "azul", "action": "BLOCK"}])
    gb = _gr(b_admin, "mesmo-nome", words=[{"word": "verde", "action": "BLOCK"}])
    return {
        "a": {"id": a_id, "admin": a_admin, "app": a_app, "g": ga},
        "b": {"id": b_id, "admin": b_admin, "app": b_app, "g": gb},
    }


from guardrails.tenancy.native_presets import CANONICAL_PRESET_NAMES

_PLATFORM_PRESET_NAMES = CANONICAL_PRESET_NAMES | frozenset({"Acme Demo PII baseline"})


def _user_guardrails(rows: list[dict]) -> list[dict]:
    return [g for g in rows if g.get("name") not in _PLATFORM_PRESET_NAMES]


def test_a_lists_only_own_guardrails(ab) -> None:
    la = client.get("/api/guardrails", headers=ab["a"]["admin"]).json()["guardrails"]
    lb = client.get("/api/guardrails", headers=ab["b"]["admin"]).json()["guardrails"]
    la_user = _user_guardrails(la)
    lb_user = _user_guardrails(lb)
    assert len(la_user) == 1 and la_user[0]["id"] == ab["a"]["g"]["id"]
    assert len(lb_user) == 1 and lb_user[0]["id"] == ab["b"]["g"]["id"]


def test_a_cannot_read_update_delete_b_by_id(ab) -> None:
    gid = ab["b"]["g"]["id"]
    assert client.get(f"/api/guardrails/{gid}", headers=ab["a"]["admin"]).status_code == 404
    assert (
        client.put(
            f"/api/guardrails/{gid}",
            json={
                "name": "hack",
                "provider": "caju_secrets",
                "mode": "pre_call",
                "config": {},
            },
            headers=ab["a"]["admin"],
        ).status_code
        == 404
    )
    assert client.delete(f"/api/guardrails/{gid}", headers=ab["a"]["admin"]).status_code == 404
    assert client.get(f"/api/guardrails/{gid}", headers=ab["b"]["admin"]).status_code == 200


def test_export_scoped(ab) -> None:
    exp = client.get("/api/guardrails/export", headers=ab["a"]["admin"])
    assert exp.status_code == 200
    doc = yaml.safe_load(exp.text)
    ids = {g["id"] for g in doc["guardrails"]}
    assert ab["a"]["g"]["id"] in ids and ab["b"]["g"]["id"] not in ids


def test_same_name_different_rules_per_tenant_v1(ab) -> None:
    ra_azul = client.post(
        "/v1/guardrail",
        json={"texts": ["oi azul"], "guardrails": ["mesmo-nome"]},
        headers=ab["a"]["app"],
    )
    rb_azul = client.post(
        "/v1/guardrail",
        json={"texts": ["oi azul"], "guardrails": ["mesmo-nome"]},
        headers=ab["b"]["app"],
    )
    ra_verde = client.post(
        "/v1/guardrail",
        json={"texts": ["oi verde"], "guardrails": ["mesmo-nome"]},
        headers=ab["a"]["app"],
    )
    rb_verde = client.post(
        "/v1/guardrail",
        json={"texts": ["oi verde"], "guardrails": ["mesmo-nome"]},
        headers=ab["b"]["app"],
    )
    assert ra_azul.status_code == 200 and rb_azul.status_code == 200
    assert ra_azul.json()["action"] == "BLOCKED" and rb_azul.json()["action"] == "NONE"
    assert ra_verde.status_code == 200 and rb_verde.status_code == 200
    assert ra_verde.json()["action"] == "NONE" and rb_verde.json()["action"] == "BLOCKED"


def test_v1_name_only_in_own_tenant_returns_404(ab) -> None:
    # B only exists in B; A's key cannot resolve it
    r = client.post(
        "/v1/guardrail",
        json={"texts": ["oi"], "guardrails": ["mesmo-nome"]},
        headers=ab["a"]["app"],
    )
    assert r.status_code == 200 and r.json()["action"] == "NONE"
    only_b = client.post(
        "/api/guardrails",
        json={
            "name": "so-b",
            "provider": "caju_content_filter",
            "mode": "pre_call",
            "config": {"words": [{"word": "unico", "action": "BLOCK"}]},
        },
        headers=ab["b"]["admin"],
    ).json()
    r404 = client.post(
        "/v1/guardrail",
        json={"texts": ["unico"], "guardrails": ["so-b"]},
        headers=ab["a"]["app"],
    )
    assert r404.status_code == 404
    assert client.get(f"/api/guardrails/{only_b['id']}", headers=ab["a"]["admin"]).status_code == 404


def test_always_on_does_not_cross_tenants(ab, platform_headers: dict[str, str]) -> None:
    always = client.put(
        f"/api/guardrails/{ab['a']['g']['id']}",
        json={
            "name": ab["a"]["g"]["name"],
            "provider": ab["a"]["g"]["provider"],
            "mode": "pre_call",
            "always_on": True,
            "config": ab["a"]["g"]["config"],
        },
        headers=ab["a"]["admin"],
    )
    assert always.status_code == 200
    rb = client.post("/v1/guardrail", json={"texts": ["oi azul"]}, headers=ab["b"]["app"])
    assert rb.status_code == 200 and rb.json()["action"] == "NONE"
    ra = client.post("/v1/guardrail", json={"texts": ["oi azul"]}, headers=ab["a"]["app"])
    assert ra.status_code == 200 and ra.json()["action"] == "BLOCKED"


def test_tenant_mismatch_in_body(ab) -> None:
    r = client.post(
        "/v1/guardrail",
        json={
            "texts": ["oi"],
            "additional_provider_specific_params": {"tenant_id": ab["b"]["id"]},
        },
        headers=ab["a"]["app"],
    )
    assert r.status_code == 403 and r.json()["detail"] == "tenant_mismatch"


def test_management_routes_accept_x_api_key_header(
    tenant_admin_headers: dict[str, str], platform_headers: dict[str, str], tenant_app_key: str
) -> None:
    admin_key = tenant_admin_headers["Authorization"].removeprefix("Bearer ").strip()
    platform_key = platform_headers["Authorization"].removeprefix("Bearer ").strip()
    for path, hdrs in (
        ("/api/session", x_api_key_headers(admin_key)),
        ("/api/guardrails", x_api_key_headers(admin_key)),
        ("/api/guardrails/export", x_api_key_headers(admin_key)),
        ("/api/monitoring/events?period=1h", x_api_key_headers(admin_key)),
        ("/api/platform/tenants", x_api_key_headers(platform_key)),
    ):
        assert client.get(path, headers=hdrs).status_code == 200, path
    assert (
        client.post(
            "/v1/guardrail",
            json={"texts": ["oi"]},
            headers=x_api_key_headers(tenant_app_key),
        ).status_code
        == 200
    )


def test_auth_401_matrix(ab, platform_headers: dict[str, str]) -> None:
    for method, path, body in _PROTECTED_ROUTES:
        assert client.request(method, path, json=body).status_code == 401
    for method, path, body in _PROTECTED_ROUTES:
        r = client.request(
            method,
            path,
            json=body,
            headers=auth_headers("invalid-key-xyz"),
        )
        assert r.status_code == 401, (method, path, r.text)
    issued = client.post(
        f"/api/platform/tenants/{ab['a']['id']}/keys",
        json={"role": "tenant_app"},
        headers=platform_headers,
    ).json()
    revoke = client.delete(f"/api/platform/keys/{issued['id']}", headers=platform_headers)
    assert revoke.status_code == 200
    revoked_hdrs = auth_headers(issued["api_key"])
    for method, path, body in _PROTECTED_ROUTES:
        r = client.request(method, path, json=body, headers=revoked_hdrs)
        assert r.status_code == 401, (method, path, r.text)


def test_tenant_app_forbidden_on_crud(ab) -> None:
    gid = ab["a"]["g"]["id"]
    assert client.get("/api/guardrails", headers=ab["a"]["app"]).status_code == 403
    assert client.get("/api/guardrails/export", headers=ab["a"]["app"]).status_code == 403
    assert client.post("/api/guardrails", json={}, headers=ab["a"]["app"]).status_code == 403
    assert (
        client.put(
            f"/api/guardrails/{gid}",
            json={
                "name": ab["a"]["g"]["name"],
                "provider": ab["a"]["g"]["provider"],
                "mode": "pre_call",
                "config": ab["a"]["g"]["config"],
            },
            headers=ab["a"]["app"],
        ).status_code
        == 403
    )
    assert client.delete(f"/api/guardrails/{gid}", headers=ab["a"]["app"]).status_code == 403


def test_monitoring_isolated_and_platform_sees_all(ab, platform_headers: dict[str, str]) -> None:
    client.post(
        "/v1/guardrail",
        json={"texts": ["oi azul"], "guardrails": ["mesmo-nome"]},
        headers=ab["a"]["app"],
    )
    client.post(
        "/v1/guardrail",
        json={"texts": ["safe"], "guardrails": ["mesmo-nome"]},
        headers=ab["b"]["app"],
    )
    ea = client.get("/api/monitoring/events", params={"period": "1h"}, headers=ab["a"]["admin"]).json()["events"]
    eb = client.get("/api/monitoring/events", params={"period": "1h"}, headers=ab["b"]["admin"]).json()["events"]
    assert len(ea) >= 1
    assert any(e.get("outcome") == "BLOCKED" for e in ea)
    assert len(eb) >= 1
    assert all(e.get("tenant_id") == ab["a"]["id"] for e in ea)
    assert all(e.get("tenant_id") == ab["b"]["id"] for e in eb)
    ep = client.get("/api/monitoring/events", params={"period": "1h"}, headers=platform_headers).json()["events"]
    tenants = {e.get("tenant_id") for e in ep}
    assert ab["a"]["id"] in tenants and ab["b"]["id"] in tenants


def test_invalid_keys_do_not_increment_rate_limit(tenant_app_key: str) -> None:
    from guardrails.rate_limit import rate_limiter

    original_limit = rate_limiter.limit
    try:
        rate_limiter.reset()
        rate_limiter.limit = 5
        valid_identity = f"key:{tenancy_store.lookup_key(tenant_app_key).id}"  # type: ignore[union-attr]
        codes = []
        for i in range(100):
            codes.append(
                client.post(
                    "/v1/guardrail",
                    json={"texts": ["oi"]},
                    headers=auth_headers(f"bogus-{i}"),
                ).status_code
            )
        assert all(c == 401 for c in codes)
        assert len(rate_limiter._hits) == 0  # noqa: SLF001
        bucket_hits = len(rate_limiter._hits.get(valid_identity, []))  # noqa: SLF001
        assert bucket_hits == 0
        ok = client.post("/v1/guardrail", json={"texts": ["oi"]}, headers=auth_headers(tenant_app_key))
        assert ok.status_code == 200
        assert len(rate_limiter._hits.get(valid_identity, [])) == 1  # noqa: SLF001
    finally:
        rate_limiter.limit = original_limit
        rate_limiter.reset()


def test_global_feature_toggle_requires_platform_admin(ab, platform_headers: dict[str, str]) -> None:
    tenant_ok = client.patch(
        "/api/features/audit_logging",
        json={"enabled": False},
        headers=ab["a"]["admin"],
    )
    assert tenant_ok.status_code == 200, tenant_ok.text
    assert tenant_ok.json()["feature"]["overridden"] is True
    ok = client.patch(
        "/api/features/audit_logging",
        json={"enabled": True},
        headers=platform_headers,
    )
    assert ok.status_code == 200
    assert client.patch(
        "/api/features/audit_logging",
        json={"enabled": False},
        headers=ab["a"]["app"],
    ).status_code == 403


def test_global_profile_requires_platform_admin(ab, platform_headers: dict[str, str]) -> None:
    denied = client.put("/api/settings/profile", json={"profile": "strict"}, headers=ab["a"]["admin"])
    assert denied.status_code == 403
    ok = client.put("/api/settings/profile", json={"profile": "lgpd"}, headers=platform_headers)
    assert ok.status_code == 200


def test_dashboard_overview_scoped_to_tenant(ab, platform_headers: dict[str, str]) -> None:
    stats_before_b = client.get("/api/dashboard/overview", headers=ab["b"]["admin"]).json()
    client.post("/v1/guardrail", json={"texts": ["só tenant a azul"]}, headers=ab["a"]["app"])
    ov_a = client.get("/api/dashboard/overview", headers=ab["a"]["admin"]).json()
    ov_b = client.get("/api/dashboard/overview", headers=ab["b"]["admin"]).json()
    ov_p = client.get("/api/dashboard/overview", headers=platform_headers).json()
    assert ov_a["totals"].get("scans", 0) >= 1
    assert all(e.get("tenant_id") == ab["a"]["id"] for e in ov_a["recent_events"])
    assert ov_b["totals"].get("scans", 0) == stats_before_b["totals"].get("scans", 0)
    tenants_in_platform = {e.get("tenant_id") for e in ov_p["recent_events"]}
    assert ab["a"]["id"] in tenants_in_platform


def test_tenant_mismatch_checked_before_rate_limit(ab) -> None:
    from guardrails.rate_limit import rate_limiter

    original_limit = rate_limiter.limit
    try:
        rate_limiter.reset()
        rate_limiter.limit = 1
        r_mismatch = client.post(
            "/v1/guardrail",
            json={
                "texts": ["oi"],
                "additional_provider_specific_params": {"tenant_id": ab["b"]["id"]},
            },
            headers=ab["a"]["app"],
        )
        assert r_mismatch.status_code == 403
        r_ok = client.post("/v1/guardrail", json={"texts": ["oi"]}, headers=ab["a"]["app"])
        assert r_ok.status_code == 200
    finally:
        rate_limiter.limit = original_limit
        rate_limiter.reset()


def test_revoke_platform_admin_key_succeeds_and_audits(platform_headers: dict[str, str]) -> None:
    issued = tenancy_store.create_api_key(None, "platform_admin")
    kid = issued["id"]
    resp = client.delete(f"/api/platform/keys/{kid}", headers=platform_headers)
    assert resp.status_code == 200, resp.text
    row = next((a for a in tenancy_store.list_audit(action="revoke_key") if a["resource_id"] == kid), None)
    assert row is not None
    assert row["tenant_id"] is None


def test_revoke_key_audit_records_tenant(ab, platform_headers: dict[str, str]) -> None:
    issued = client.post(
        f"/api/platform/tenants/{ab['a']['id']}/keys",
        json={"role": "tenant_app"},
        headers=platform_headers,
    ).json()
    rid = issued["id"]
    client.delete(f"/api/platform/keys/{rid}", headers=platform_headers)
    row = next((a for a in tenancy_store.list_audit(action="revoke_key") if a["resource_id"] == rid), None)
    assert row is not None
    assert row["tenant_id"] == ab["a"]["id"]


@pytest.mark.parametrize("runtime_env", ["production", "staging"])
def test_startup_requires_pepper_outside_dev(
    monkeypatch: pytest.MonkeyPatch, runtime_env: str
) -> None:
    monkeypatch.setenv("CAJU_ENV", runtime_env)
    monkeypatch.delenv("CAJU_KEY_PEPPER", raising=False)
    with pytest.raises(RuntimeError):
        validate_key_pepper_for_runtime()
    monkeypatch.setenv("CAJU_KEY_PEPPER", "dev-pepper-not-for-production")
    with pytest.raises(RuntimeError):
        validate_key_pepper_for_runtime()
    monkeypatch.setenv("CAJU_KEY_PEPPER", f"{runtime_env}-secret-pepper")
    validate_key_pepper_for_runtime()


def test_migration_idempotent_default_tenant() -> None:
    path = Path(tempfile.mkdtemp()) / "legacy.sqlite"
    conn = sqlite3.connect(path)
    conn.execute(
        """
        CREATE TABLE managed_guardrails (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL UNIQUE COLLATE NOCASE,
            provider TEXT NOT NULL,
            mode TEXT NOT NULL,
            always_on INTEGER NOT NULL DEFAULT 0,
            config TEXT NOT NULL DEFAULT '{}',
            created_ms INTEGER NOT NULL,
            updated_ms INTEGER NOT NULL
        )
        """
    )
    conn.execute(
        "INSERT INTO managed_guardrails VALUES ('gr_legacy','leg','caju_secrets','pre_call',0,'{}',1,1)"
    )
    conn.commit()
    conn.close()
    s1 = GuardrailStore(path)
    assert s1.get("default", "leg") is not None
    s2 = GuardrailStore(path)
    assert s2.get("default", "leg") is not None