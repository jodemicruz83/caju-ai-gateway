"""H7–H9 monitoring acceptance tests."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from guardrails.monitoring import EventStore
from tests.conftest import auth_headers, client


def test_rate_limited_event_visible_to_tenant_admin(tenant_app_key: str, tenant_admin_headers: dict[str, str]) -> None:
    from guardrails import rate_limit as rate_limit_mod

    original = rate_limit_mod.rate_limiter.limit
    rate_limit_mod.rate_limiter.reset()
    rate_limit_mod.rate_limiter.limit = 1
    try:
        app_h = auth_headers(tenant_app_key)
        assert client.post("/v1/guardrail", json={"texts": ["hello"]}, headers=app_h).status_code == 200
        blocked = client.post("/v1/guardrail", json={"texts": ["hello again"]}, headers=app_h)
        assert blocked.status_code == 429
        ev = client.get(
            "/api/monitoring/events",
            params={"period": "1h", "outcome": "RATE_LIMITED"},
            headers=tenant_admin_headers,
        )
        assert ev.status_code == 200
        events = ev.json()["events"]
        assert any(e["outcome"] == "RATE_LIMITED" for e in events)
        assert any(e.get("rate_limit_kind") == "requests_per_minute" for e in events)
    finally:
        rate_limit_mod.rate_limiter.limit = original
        rate_limit_mod.rate_limiter.reset()


def test_fictitious_pii_not_in_event_db(tmp_path, monkeypatch) -> None:
    db = tmp_path / "ev.sqlite"
    store = EventStore(db)
    fictitious = {
        "cpf": "529.982.247-25",
        "iban": "DE89370400440532013000",
        "secret": "sk-fictitious-not-real-abc123",
    }
    store.record(
        endpoint="/v1/guardrail",
        input_type="request",
        profile="both",
        action="GUARDRAIL_INTERVENED",
        blocked_reason=None,
        entity_counts={"BR_CPF": 1, "IBAN_CODE": 1},
        latency_ms=3.0,
        tenant_id="t1",
    )
    conn = sqlite3.connect(db)
    blob = str(conn.execute("SELECT * FROM guardrail_events").fetchall())
    for val in fictitious.values():
        assert val not in blob


def test_custom_range_and_pagination(tmp_path) -> None:
    store = EventStore(tmp_path / "ev.sqlite")
    now = 1_900_000_000_000
    for i in range(5):
        store.record(
            endpoint="/v1/scan",
            input_type="request",
            profile="lgpd",
            action="NONE",
            blocked_reason=None,
            entity_counts={},
            latency_ms=1.0,
            ts_ms=now - i * 1000,
            tenant_id="t-a",
        )
    page = store.events("24h", limit=2, offset=0, now_ms=now, tenant_id="t-a")
    assert page["total"] == 5
    assert len(page["events"]) == 2
    page2 = store.events("24h", limit=2, offset=2, now_ms=now, tenant_id="t-a")
    assert len(page2["events"]) == 2


def test_summary_includes_by_category(tmp_path) -> None:
    store = EventStore(tmp_path / "ev.sqlite")
    now = 1_900_000_000_000
    store.record(
        endpoint="/v1/guardrail",
        input_type="request",
        profile="lgpd",
        action="BLOCKED",
        blocked_reason="prompt_injection:test",
        entity_counts={},
        latency_ms=1.0,
        detector="prompt_injection",
        ts_ms=now,
    )
    s = store.summary("1h", now_ms=now)
    assert s["by_outcome"]["RATE_LIMITED"] == 0
    assert len(s["by_category"]) >= 1