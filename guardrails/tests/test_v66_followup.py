"""v6.6 follow-up — platform-managed NeMo/GAI, QA fixes."""

from __future__ import annotations

import uuid

import pytest

from guardrails.managed.nemo_guardrails import apply_nemo_guardrails
from guardrails.managed.platform_services import (
    GUARDRAILS_AI_PLATFORM_CONFIG,
    GUARDRAILS_AI_PLATFORM_GUARDRAIL_NAME,
    NEMO_PLATFORM_CONFIG,
    NEMO_PLATFORM_GUARDRAIL_NAME,
    materialize_guardrails_ai_config,
    materialize_nemo_config,
)
from guardrails.managed.schemas import GuardrailsAiConfig, NemoGuardrailsConfig
from guardrails.managed.store import guardrail_store

from tests.conftest import client, platform_headers
from tests.test_v65_h20_h21 import _create_tenant


def test_platform_managed_config_accepts_empty_endpoint() -> None:
    NemoGuardrailsConfig.model_validate({**NEMO_PLATFORM_CONFIG, "platform_managed": True})
    GuardrailsAiConfig.model_validate({**GUARDRAILS_AI_PLATFORM_CONFIG, "platform_managed": True})


def test_resolve_nemo_and_gai_urls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NEMO_GUARDRAILS_URL", raising=False)
    monkeypatch.delenv("GUARDRAILS_AI_URL", raising=False)
    assert materialize_nemo_config(NEMO_PLATFORM_CONFIG)["endpoint_url"] == "http://nemo-guardrails:8000"
    assert (
        materialize_guardrails_ai_config(GUARDRAILS_AI_PLATFORM_CONFIG)["endpoint_url"]
        == "http://guardrails-api:8000"
    )
    monkeypatch.setenv("NEMO_GUARDRAILS_URL", "http://env-nemo:8000")
    monkeypatch.setenv("GUARDRAILS_AI_URL", "http://env-gai:8000")
    assert materialize_nemo_config(NEMO_PLATFORM_CONFIG)["endpoint_url"] == "http://env-nemo:8000"
    assert materialize_guardrails_ai_config(GUARDRAILS_AI_PLATFORM_CONFIG)["endpoint_url"] == "http://env-gai:8000"


def test_new_tenant_gets_platform_managed_guardrails(platform_headers: dict) -> None:
    body = _create_tenant(platform_headers, name=f"pm-{uuid.uuid4().hex[:6]}")
    tid = body["id"]
    names = {g["name"] for g in guardrail_store.list(tid)}
    assert NEMO_PLATFORM_GUARDRAIL_NAME in names
    assert GUARDRAILS_AI_PLATFORM_GUARDRAIL_NAME in names
    nemo = next(g for g in guardrail_store.list(tid) if g["name"] == NEMO_PLATFORM_GUARDRAIL_NAME)
    assert nemo["config"].get("platform_managed") is True
    assert nemo["config"].get("enabled") is True
    assert nemo["config"].get("endpoint_url") == ""


def test_platform_managed_toggle_api(platform_headers: dict) -> None:
    body = _create_tenant(platform_headers, name=f"tog-{uuid.uuid4().hex[:6]}")
    tid = body["id"]
    get = client.get(
        f"/api/engines/platform-managed/nemo_guardrails?tenant_id={tid}",
        headers=platform_headers,
    )
    assert get.status_code == 200, get.text
    assert get.json()["enabled"] is True
    off = client.put(
        f"/api/engines/platform-managed/nemo_guardrails?tenant_id={tid}",
        json={"enabled": False},
        headers=platform_headers,
    )
    assert off.status_code == 200, off.text
    assert off.json()["enabled"] is False
    _, block, _, _, _, detail = apply_nemo_guardrails(
        off.json()["guardrail"]["config"],
        ["hello"],
        mode="pre_call",
        input_type="request",
    )
    assert block is None and detail == "nemo:disabled"


def test_cors_no_credentials_for_disallowed_origin(platform_headers: dict) -> None:
    headers = {**platform_headers, "Origin": "https://unlisted-evil.example"}
    res = client.get("/api/features?tenant_id=default", headers=headers)
    assert res.status_code == 200
    cred = res.headers.get("access-control-allow-credentials", "").lower()
    assert cred != "true"


def test_cors_allows_credentials_for_listed_origin(platform_headers: dict) -> None:
    headers = {**platform_headers, "Origin": "http://testserver"}
    res = client.get("/api/features?tenant_id=default", headers=headers)
    assert res.status_code == 200
    assert res.headers.get("access-control-allow-credentials", "").lower() == "true"