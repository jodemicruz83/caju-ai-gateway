"""v6.5 H20 multi-tenant provisioning and engine status."""

from __future__ import annotations

import json
import os
import sqlite3
import uuid

import pytest

from guardrails.managed.store import guardrail_store
from guardrails.tenancy.provisioning import seed_demo_tenants
from guardrails.tenancy.store import TenancyStore, hash_api_key, tenancy_store
from tests.conftest import auth_headers, client, platform_headers, tenant_admin_headers


def _create_tenant(platform_headers: dict[str, str], name: str | None = None) -> dict:
    unique = name or f"v65-{uuid.uuid4().hex[:8]}"
    res = client.post("/api/tenants", json={"name": unique}, headers=platform_headers)
    assert res.status_code == 201, res.text
    return res.json()


def _tenant_admin_for(tenant_id: str, platform_headers: dict[str, str]) -> dict[str, str]:
    issued = client.post(
        f"/api/platform/tenants/{tenant_id}/keys",
        json={"role": "tenant_admin"},
        headers=platform_headers,
    )
    assert issued.status_code == 201, issued.text
    return auth_headers(issued.json()["api_key"])


def test_new_tenant_provisioning_and_secrets(platform_headers: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "gsk-test-not-persisted")
    monkeypatch.setenv("OPENROUTER_API_KEY", "or-test-not-persisted")
    body = _create_tenant(platform_headers)
    tid = body["id"]
    assert body.get("tenant_app_key", {}).get("api_key", "").startswith("caju_")

    gw = client.get(f"/api/gateway/config?tenant_id={tid}", headers=platform_headers)
    assert gw.status_code == 200, gw.text
    cfg = gw.json()["config"]
    assert cfg["provider"] == "groq"
    assert cfg["saved"] is True
    assert cfg["fallback_provider"] == "openrouter"
    assert cfg["groq_env_configured"] is True
    assert cfg["openrouter_env_configured"] is True
    assert "gsk-test" not in gw.text
    assert "or-test" not in gw.text

    listed = client.get(f"/api/platform/tenants/{tid}/keys", headers=platform_headers).json()["keys"]
    app_keys = [k for k in listed if k["role"] == "tenant_app"]
    assert len(app_keys) >= 1
    assert "api_key" not in json.dumps(listed)

    conn = sqlite3.connect(os.environ["CAJU_GUARDRAILS_DB"])
    rows = conn.execute("SELECT key_hash FROM api_keys WHERE tenant_id = ?", (tid,)).fetchall()
    conn.close()
    plaintext = body["tenant_app_key"]["api_key"]
    assert all(r[0] != plaintext for r in rows)
    assert hash_api_key(plaintext) in {r[0] for r in rows}

    providers = {g["provider"] for g in guardrail_store.list(tid)}
    assert "caju_pii" in providers
    assert all(p.startswith(("caju_", "nemo_", "guardrails_ai")) for p in providers)


def test_platform_admin_isolation_and_seed_demo(platform_headers: dict[str, str]) -> None:
    seed_demo_tenants()
    demo_hdr = _tenant_admin_for("acme-demo", platform_headers)
    default_hdr = _tenant_admin_for("default", platform_headers)

    pii_demo = {
        "name": "acme-demo-isolation",
        "provider": "caju_pii",
        "mode": "pre_call",
        "always_on": False,
        "config": {"entities": [{"entity": "PERSON", "action": "MASK"}], "threshold": 0.8, "data_regime": "lgpd"},
    }
    assert client.post("/api/guardrails?tenant_id=acme-demo", json=pii_demo, headers=platform_headers).status_code == 201

    assert client.get("/api/guardrails?tenant_id=default", headers=platform_headers).json()
    default_scope_names = {g["name"] for g in client.get("/api/guardrails?tenant_id=default", headers=platform_headers).json()["guardrails"]}
    assert "acme-demo-isolation" not in default_scope_names

    default_names = {g["name"] for g in client.get("/api/guardrails?tenant_id=default", headers=platform_headers).json()["guardrails"]}
    assert "acme-demo-isolation" not in default_names

    denied_list = client.get("/api/tenants", headers=demo_hdr)
    assert denied_list.status_code == 403

    cross_read = client.get("/api/guardrails?tenant_id=default", headers=demo_hdr)
    assert cross_read.status_code == 404

    cross_write = client.post("/api/guardrails?tenant_id=default", json=pii_demo, headers=demo_hdr)
    assert cross_write.status_code in (403, 404)


def test_engine_status_native_only_scope(platform_headers: dict[str, str]) -> None:
    body = _create_tenant(platform_headers)
    tid = body["id"]
    status = client.get(f"/api/engines/status?tenant_id={tid}", headers=platform_headers)
    assert status.status_code == 200, status.text
    engines = {e["provider"]: e for e in status.json()["engines"]}
    assert engines["caju_native"]["badge"] == "Active (Native)"
    assert set(engines) <= {"caju_native", "nemo_guardrails", "guardrails_ai"}

    pii = next(g for g in guardrail_store.list(tid) if g["provider"] == "caju_pii")
    test = client.post(
        f"/api/guardrails/test?tenant_id={tid}",
        json={"guardrails": [pii["name"]], "text": "Meu CPF e 529.982.247-25", "input_type": "request"},
        headers=platform_headers,
    )
    assert test.status_code == 200, test.text
    payload = test.json()
    assert payload["action"] in ("BLOCKED", "GUARDRAIL_INTERVENED")


def test_rotate_gateway_key_masks_storage(platform_headers: dict[str, str]) -> None:
    body = _create_tenant(platform_headers)
    tid = body["id"]
    first = body["tenant_app_key"]["api_key"]
    rot = client.post(f"/api/tenants/{tid}/gateway-key/rotate", headers=platform_headers)
    assert rot.status_code == 201, rot.text
    second = rot.json()["api_key"]
    assert second != first
    get_cfg = client.get(f"/api/gateway/config?tenant_id={tid}", headers=platform_headers)
    assert "api_key" not in get_cfg.text.lower() or "<CAJU_TENANT_APP_KEY>" in get_cfg.text


def test_alias_api_tenants_list(platform_headers: dict[str, str]) -> None:
    listed = client.get("/api/tenants", headers=platform_headers)
    assert listed.status_code == 200
    ids = {t["id"] for t in listed.json()["tenants"]}
    assert "default" in ids