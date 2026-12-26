"""Product feature flags for the open-source gateway (open_gateway scope)."""

from __future__ import annotations

import pytest

from guardrails.product_features import validate_boot

from conftest import client, platform_headers


def test_product_features_on_get_features(platform_headers: dict) -> None:
    res = client.get("/api/features?tenant_id=default", headers=platform_headers)
    assert res.status_code == 200
    assert res.headers.get("cache-control") == "no-store"
    body = res.json()
    assert body["open_gateway"] is True
    assert body["mode"] == "open_gateway_only"
    assert body["product_set"] == ["open_gateway"]


def test_put_tenant_product_features(platform_headers: dict) -> None:
    try:
        res = client.put(
            "/api/tenants/default/features",
            json={"open_gateway": False},
            headers=platform_headers,
        )
        assert res.status_code == 200, res.text
        assert res.json()["open_gateway"] is False
        assert res.json()["mode"] == "none"
    finally:
        client.put(
            "/api/tenants/default/features",
            json={"open_gateway": True},
            headers=platform_headers,
        )
    body = client.get("/api/features?tenant_id=default", headers=platform_headers).json()
    assert body["open_gateway"] is True


def test_put_tenant_product_features_rejects_unknown_product(platform_headers: dict) -> None:
    res = client.put(
        "/api/tenants/default/features",
        json={"unknown_product": True},
        headers=platform_headers,
    )
    assert res.status_code == 422


def test_boot_fail_fast_open_gateway_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAJU_FEATURE_OPEN_GATEWAY", "false")
    with pytest.raises(RuntimeError):
        validate_boot()


def test_anonymous_features_401() -> None:
    assert client.get("/api/features").status_code == 401
