import sqlite3

from guardrails.monitoring import EventStore


def test_summary_counts_outcomes_reasons_entities_and_latency(tmp_path):
    store = EventStore(tmp_path / "ev.sqlite")
    now = 1_800_000_000_000
    store.record(
        endpoint="/v1/guardrail",
        input_type="request",
        profile="lgpd",
        action="GUARDRAIL_INTERVENED",
        blocked_reason=None,
        entity_counts={"BR_CPF": 1, "EMAIL_ADDRESS": 1},
        latency_ms=100,
        detector="presidio",
        ts_ms=now - 1000,
    )
    store.record(
        endpoint="/v1/guardrail",
        input_type="request",
        profile="lgpd",
        action="BLOCKED",
        blocked_reason="prompt_injection:instruction_override",
        entity_counts={},
        latency_ms=20,
        detector="prompt_injection",
        ts_ms=now - 2000,
    )
    store.record(
        endpoint="/v1/scan",
        input_type="request",
        profile="lgpd",
        action="NONE",
        blocked_reason=None,
        entity_counts={},
        latency_ms=50,
        ts_ms=now - 3000,
    )
    store.record(
        endpoint="/v1/scan",
        input_type="request",
        profile="lgpd",
        action="NONE",
        blocked_reason=None,
        entity_counts={},
        latency_ms=50,
        ts_ms=now - 2 * 86400 * 1000,
    )

    s = store.summary("24h", now_ms=now)
    assert s["total"] == 3
    assert s["by_outcome"] == {
        "PASSED": 1,
        "GUARDRAIL_INTERVENED": 1,
        "BLOCKED": 1,
        "RATE_LIMITED": 0,
    }
    assert s["top_blocked_reasons"] == [
        {"reason": "prompt_injection:instruction_override", "count": 1}
    ]
    assert {e["entity"]: e["count"] for e in s["entities"]} == {
        "BR_CPF": 1,
        "EMAIL_ADDRESS": 1,
    }
    assert s["latency_ms"]["p50"] == 50
    assert s["recent"][0]["endpoint"] == "/v1/guardrail"
    assert s["recent"][0]["detector"] == "presidio"
    assert sum(
        b["PASSED"] + b["BLOCKED"] + b["GUARDRAIL_INTERVENED"] + b.get("RATE_LIMITED", 0)
        for b in s["timeseries"]
    ) == 3
    assert store.summary("7d", now_ms=now)["total"] == 4


def test_schema_has_no_text_column(tmp_path):
    store = EventStore(tmp_path / "ev.sqlite")
    cols = [r[1] for r in sqlite3.connect(store.path).execute("PRAGMA table_info(guardrail_events)")]
    assert "detector" in cols
    assert not any(c in ("prompt", "text", "body") for c in cols)
