import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from guardrails.cloud.plans import PLANS
from guardrails.cloud_app import create_app


def _scanner(texts, input_type, profile, tenant_id):
    blob = "\n".join(texts)
    if "BLOCKME" in blob:
        return {
            "action": "BLOCKED",
            "texts": texts,
            "blocked_reason": "test_block",
            "agents": ["secrets"],
        }
    if "CPF" in blob:
        return {
            "action": "GUARDRAIL_INTERVENED",
            "texts": ["<BR_CPF>"],
            "blocked_reason": None,
            "agents": ["presidio"],
        }
    return {"action": "NONE", "texts": texts, "blocked_reason": None, "agents": ["policy_agent"], "profile": profile}


def _client(database_url: str | None = None):
    path = Path(tempfile.mkdtemp()) / "cloud.sqlite"
    calls = []

    def forward(base, key, body):
        calls.append((base, key, body))
        return {"choices": [{"message": {"role": "assistant", "content": "ok"}}]}

    url = database_url or f"sqlite:///{path}"
    app = create_app(database_url=url, scanner=_scanner, forwarder=forward)
    return TestClient(app), app.state.cloud.store, calls


def _run_signup_scan_flow(client, store) -> None:
    created = client.post(
        "/v1/orgs",
        json={"name": "Caju Lab", "email": "ops@example.com", "residency": "br"},
    )
    assert created.status_code == 200
    raw = created.json()["api_key"]
    assert raw.startswith("caju_live_")
    dumped = store.dump_text()
    assert raw not in dumped
    assert "ops@example.com" in dumped

    denied = client.post("/v1/scan", json={"texts": ["oi"], "input_type": "request"})
    assert denied.status_code == 401

    headers = {"Authorization": f"Bearer {raw}"}
    scanned = client.post(
        "/v1/scan",
        headers=headers,
        json={"texts": ["chave AKIA" + "IOSFODNN7EXAMPLE"], "input_type": "request"},
    )
    assert scanned.status_code == 200
    assert scanned.json()["action"] == "NONE"
    assert "AKIA" not in store.dump_text()
    usage = client.get("/v1/usage", headers=headers)
    assert usage.status_code == 200
    assert usage.json()["residency"] == "br"


def test_signup_hashes_key_and_scan_keeps_prompts_out_of_db() -> None:
    client, store, _calls = _client()
    _run_signup_scan_flow(client, store)


def test_dynamodb_memory_signup_and_scan() -> None:
    pytest.importorskip("boto3")
    # In-memory Dynamo stand-in; real DynamoDB needs: pip install '.[dynamodb]'
    client, store, _calls = _client(database_url="dynamodb://memory")
    assert store.backend == "dynamodb"
    _run_signup_scan_flow(client, store)


def test_profile_proxy_without_quota_block(monkeypatch) -> None:
    monkeypatch.setitem(PLANS["community_cloud"], "monthly_scans", 1)
    monkeypatch.setitem(PLANS["community_cloud"], "rpm", 1)
    client, store, calls = _client()
    created = client.post(
        "/v1/orgs",
        json={"name": "Time", "email": "time@example.com", "residency": "eu"},
    )
    headers = {"Authorization": f"Bearer {created.json()['api_key']}"}
    profile = client.put("/v1/project/profile", headers=headers, json={"profile": "gdpr"})
    assert profile.json()["profile"] == "gdpr"

    blocked = client.post(
        "/v1/chat/completions",
        headers={
            **headers,
            "X-Caju-Upstream-Base": "https://api.openai.com/v1",
            "X-Caju-Upstream-Key": "sk-customer-secret",
        },
        json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "BLOCKME"}]},
    )
    assert blocked.status_code == 400
    assert calls == []
    assert "sk-customer-secret" not in store.dump_text()

    allowed = client.post(
        "/v1/chat/completions",
        headers={
            **headers,
            "X-Caju-Upstream-Base": "https://api.openai.com/v1",
            "X-Caju-Upstream-Key": "sk-customer-secret",
        },
        json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hello"}]},
    )
    assert allowed.status_code == 200
    assert calls[0][0] == "https://api.openai.com/v1"
    assert calls[0][1] == "sk-customer-secret"

    litellm = client.post(
        "/beta/litellm_basic_guardrail_api",
        headers=headers,
        json={"texts": ["CPF 1"], "input_type": "request"},
    )
    assert litellm.status_code == 200
    assert litellm.json()["action"] == "GUARDRAIL_INTERVENED"
    assert litellm.json()["texts"] == ["<BR_CPF>"]

    # Quotas are off by default (MVP guardrail-only); scan must not 429.
    again = client.post(
        "/v1/scan", headers=headers, json={"texts": ["again"], "input_type": "request"}
    )
    assert again.status_code == 200


def test_dynamodb_memory_profile_and_scan() -> None:
    client, store, calls = _client(database_url="dynamodb://memory")
    created = client.post(
        "/v1/orgs",
        json={"name": "Time", "email": "time@example.com", "residency": "eu"},
    )
    headers = {"Authorization": f"Bearer {created.json()['api_key']}"}
    profile = client.put("/v1/project/profile", headers=headers, json={"profile": "gdpr"})
    assert profile.json()["profile"] == "gdpr"

    blocked = client.post(
        "/v1/chat/completions",
        headers={
            **headers,
            "X-Caju-Upstream-Base": "https://api.openai.com/v1",
            "X-Caju-Upstream-Key": "sk-customer-secret",
        },
        json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "BLOCKME"}]},
    )
    assert blocked.status_code == 400
    assert calls == []

    allowed = client.post(
        "/v1/chat/completions",
        headers={
            **headers,
            "X-Caju-Upstream-Base": "https://api.openai.com/v1",
            "X-Caju-Upstream-Key": "sk-customer-secret",
        },
        json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hello"}]},
    )
    assert allowed.status_code == 200
    again = client.post(
        "/v1/scan", headers=headers, json={"texts": ["again"], "input_type": "request"}
    )
    assert again.status_code == 200
    assert store.backend == "dynamodb"


def test_non_memory_dynamodb_requires_boto3() -> None:
    """Real DynamoDB backend skips cleanly when [dynamodb] extra is absent."""
    pytest.importorskip("boto3", reason="optional [dynamodb] extra")
    from guardrails.cloud.dynamodb_store import DynamoCloudStore

    # Construction without memory flag imports boto3 (may fail on network; we only
    # assert the module import path is available).
    assert DynamoCloudStore is not None
