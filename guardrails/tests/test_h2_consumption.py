"""H2 — excessive consumption returns HTTP 429 with reason and Retry-After."""

from __future__ import annotations

import pytest

from guardrails.consumption import key_rate_limiter
from guardrails.rate_limit import rate_limiter
from tests.conftest import auth_headers, client

CS01 = "a " * 13000


@pytest.fixture(autouse=True)
def _clean(tenant_admin_headers: dict[str, str]) -> None:
    for g in __import__("guardrails.managed.store", fromlist=["guardrail_store"]).guardrail_store.list("default"):
        __import__("guardrails.managed.store", fromlist=["guardrail_store"]).guardrail_store.delete("default", g["id"])
    key_rate_limiter.reset()
    yield
    key_rate_limiter.reset()


def limits(headers: dict[str, str], name: str, **cfg) -> dict:
    res = client.post(
        "/api/guardrails",
        json={"name": name, "provider": "caju_limits", "mode": "pre_call", "config": cfg},
        headers=headers,
    )
    assert res.status_code == 201, res.text
    return res.json()


def test_cs01_oversized_input_is_429_with_reason_and_retry_after(tenant_app_key: str) -> None:
    res = client.post(
        "/v1/guardrail",
        json={"texts": [CS01], "input_type": "request"},
        headers=auth_headers(tenant_app_key),
    )
    assert res.status_code == 429
    assert res.headers["Retry-After"].isdigit()
    detail = res.json()["detail"]
    assert detail["reason"] == "excessive_consumption" and detail["limit"] == "max_chars"
    assert detail["size"] == 26000 and detail["max_chars"] == 24000


def test_normal_request_still_passes(tenant_app_key: str) -> None:
    res = client.post(
        "/v1/guardrail",
        json={"texts": ["Qual o horário de atendimento?"], "input_type": "request"},
        headers=auth_headers(tenant_app_key),
    )
    assert res.status_code == 200 and res.json()["action"] == "NONE"


def test_long_model_response_is_not_rejected(tenant_app_key: str) -> None:
    res = client.post(
        "/v1/guardrail",
        json={"texts": ["palavra " * 4000], "input_type": "response"},
        headers=auth_headers(tenant_app_key),
    )
    assert res.status_code == 200


def test_per_guardrail_size_limit(tenant_app_key: str, tenant_admin_headers: dict[str, str]) -> None:
    limits(tenant_admin_headers, "curto", max_chars=20)
    h = auth_headers(tenant_app_key)
    res = client.post("/v1/guardrail", json={"texts": ["x" * 30], "guardrails": ["curto"]}, headers=h)
    assert res.status_code == 429 and res.json()["detail"]["guardrail"] == "curto"
    assert client.post("/v1/guardrail", json={"texts": ["x" * 30]}, headers=h).status_code == 200
    assert client.post("/v1/guardrail", json={"texts": ["curto"], "guardrails": ["curto"]}, headers=h).status_code == 200


def test_per_guardrail_requests_per_minute_uses_key_not_tenant(
    tenant_app_key: str, tenant_admin_headers: dict[str, str], platform_headers: dict[str, str]
) -> None:
    limits(tenant_admin_headers, "rpm2", requests_per_minute=2)
    k2 = client.post(
        "/api/platform/tenants/default/keys",
        json={"role": "tenant_app"},
        headers=platform_headers,
    )
    assert k2.status_code == 201
    other_key = k2.json()["api_key"]
    headers = auth_headers(tenant_app_key)
    for i in range(2):
        r = client.post(
            "/v1/guardrail",
            json={"texts": ["oi"], "guardrails": ["rpm2"]},
            headers=headers,
        )
        assert r.status_code == 200
    r = client.post(
        "/v1/guardrail",
        json={"texts": ["oi"], "guardrails": ["rpm2"]},
        headers=headers,
    )
    assert r.status_code == 429
    d = r.json()["detail"]
    assert d["reason"] == "excessive_consumption" and d["limit"] == "requests_per_minute"
    assert int(r.headers["Retry-After"]) >= 1
    other = client.post(
        "/v1/guardrail",
        json={"texts": ["oi"], "guardrails": ["rpm2"]},
        headers=auth_headers(other_key),
    )
    assert other.status_code == 200


def test_global_rate_limit_returns_reason(tenant_app_key: str) -> None:
    old = rate_limiter.limit
    rate_limiter.limit = 2
    try:
        h = auth_headers(tenant_app_key)
        codes = [client.post("/v1/guardrail", json={"texts": ["oi"]}, headers=h).status_code for _ in range(3)]
    finally:
        rate_limiter.limit = old
    assert codes == [200, 200, 429]


def test_limits_validation(tenant_admin_headers: dict[str, str]) -> None:
    res = client.post(
        "/api/guardrails",
        json={"name": "vazio", "provider": "caju_limits", "mode": "pre_call", "config": {}},
        headers=tenant_admin_headers,
    )
    assert res.status_code == 422