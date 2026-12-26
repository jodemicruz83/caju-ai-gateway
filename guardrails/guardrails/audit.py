"""OpenTelemetry-friendly audit events (no raw PII values)."""

from __future__ import annotations

import json
import logging
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Literal, Optional

_audit_log = logging.getLogger("guardrails.audit")


@dataclass
class AuditEvent:
    event_id: str
    timestamp_ms: int
    event_type: Literal["guardrail.scan", "guardrail.block", "guardrail.mask"]
    profile: str
    input_type: Literal["request", "response"]
    entity_counts: Dict[str, int] = field(default_factory=dict)
    injection_rules: List[str] = field(default_factory=list)
    latency_ms: Optional[float] = None
    litellm_call_id: Optional[str] = None
    litellm_trace_id: Optional[str] = None
    outcome: Literal["none", "blocked", "masked"] = "none"
    tenant_id: Optional[str] = None

    def to_otel_json(self) -> Dict[str, Any]:
        body = asdict(self)
        body["attributes"] = {
            "guardrails.profile": self.profile,
            "guardrails.input_type": self.input_type,
            "guardrails.outcome": self.outcome,
        }
        return body


def emit_audit(event: AuditEvent) -> None:
    from guardrails.features import feature_store
    from guardrails.stats import stats_store

    tenant_id = event.tenant_id
    if feature_store.is_enabled("audit_logging", tenant_id):
        _audit_log.info(json.dumps(event.to_otel_json(), ensure_ascii=False))
    stats_store.record(event)


def new_event_id() -> str:
    return str(uuid.uuid4())