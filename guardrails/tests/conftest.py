"""Shared test env (set before guardrails modules load) and auth helpers."""

from __future__ import annotations

import os
import tempfile

_test_dir = tempfile.mkdtemp(prefix="caju-test-")
os.environ.setdefault("CAJU_GUARDRAILS_DB", os.path.join(_test_dir, "guardrails.sqlite"))
os.environ.setdefault("CAJU_EVENTS_DB", os.path.join(_test_dir, "events.sqlite"))
os.environ.setdefault("CAJU_KEY_PEPPER", "test-pepper-unit-tests-only")
os.environ.setdefault("CAJU_BOOTSTRAP_ADMIN_KEY", "caju_test_bootstrap_admin_key_unit")
os.environ.setdefault("CAJU_TOTP_ENCRYPTION_KEY", "test-totp-key-unit-tests-only")
os.environ.setdefault("CAJU_PORTAL_ORIGIN", "http://testserver")

import pytest
from fastapi.testclient import TestClient

from guardrails.app import app
from guardrails.managed.store import guardrail_store
from guardrails.monitoring import event_store
from guardrails.tenancy.store import tenancy_store

client = TestClient(app)


def auth_headers(api_key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {api_key}"}


def x_api_key_headers(api_key: str) -> dict[str, str]:
    return {"X-Api-Key": api_key}


@pytest.fixture
def platform_admin_key() -> str:
    return os.environ["CAJU_BOOTSTRAP_ADMIN_KEY"]


@pytest.fixture
def platform_headers(platform_admin_key: str) -> dict[str, str]:
    return auth_headers(platform_admin_key)


@pytest.fixture(autouse=True)
def _clean_guardrails(platform_headers: dict[str, str]) -> None:
    for g in guardrail_store.list("default"):
        guardrail_store.delete("default", g["id"])
    for tid in ("tenant_a", "tenant_b"):
        for g in guardrail_store.list(tid):
            guardrail_store.delete(tid, g["id"])
    yield


@pytest.fixture
def tenant_admin_headers(platform_headers: dict[str, str]) -> dict[str, str]:
    res = client.post(
        "/api/platform/tenants/default/keys",
        json={"role": "tenant_admin"},
        headers=platform_headers,
    )
    assert res.status_code == 201, res.text
    return auth_headers(res.json()["api_key"])


@pytest.fixture
def tenant_app_key(platform_headers: dict[str, str]) -> str:
    res = client.post(
        "/api/platform/tenants/default/keys",
        json={"role": "tenant_app"},
        headers=platform_headers,
    )
    assert res.status_code == 201, res.text
    return res.json()["api_key"]