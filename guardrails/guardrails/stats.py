"""In-memory telemetry for the Caju AI operations dashboard."""

from __future__ import annotations

import threading
import time
from collections import Counter, deque
from dataclasses import asdict, dataclass, field
from typing import Any, Deque, Dict, List, Optional

from guardrails.audit import AuditEvent


@dataclass
class DashboardSnapshot:
    product: str
    uptime_seconds: float
    totals: Dict[str, int]
    entity_counts: Dict[str, int]
    avg_latency_ms: float
    recent_events: List[Dict[str, Any]]
    last_scan_at_ms: Optional[int] = None


class StatsStore:
    def __init__(self, maxlen: int = 200) -> None:
        self._lock = threading.RLock()
        self._started_at = time.time()
        self._totals: Counter[str] = Counter()
        self._entities: Counter[str] = Counter()
        self._latency_sum = 0.0
        self._latency_n = 0
        self._events: Deque[Dict[str, Any]] = deque(maxlen=maxlen)
        self._last_scan_at_ms: Optional[int] = None

    def record(self, event: AuditEvent) -> None:
        with self._lock:
            self._totals["scans"] += 1
            self._totals[event.outcome] += 1
            self._totals[f"type:{event.event_type}"] += 1
            self._entities.update(event.entity_counts)
            if event.latency_ms is not None:
                self._latency_sum += event.latency_ms
                self._latency_n += 1
            self._last_scan_at_ms = event.timestamp_ms
            payload = asdict(event)
            # never store free-text; AuditEvent already excludes raw PII
            self._events.appendleft(payload)

    def snapshot(self, tenant_id: Optional[str] = None) -> DashboardSnapshot:
        with self._lock:
            events = list(self._events)
            if tenant_id is not None:
                events = [e for e in events if e.get("tenant_id") == tenant_id]
            totals: Counter[str] = Counter()
            entities: Counter[str] = Counter()
            latency_sum = 0.0
            latency_n = 0
            last_scan: Optional[int] = None
            for e in events:
                totals["scans"] += 1
                totals[e.get("outcome", "none")] += 1
                totals[f"type:{e.get('event_type', '')}"] += 1
                for k, v in (e.get("entity_counts") or {}).items():
                    entities[k] += int(v)
                lat = e.get("latency_ms")
                if lat is not None:
                    latency_sum += float(lat)
                    latency_n += 1
                ts = e.get("timestamp_ms")
                if ts is not None and (last_scan is None or ts > last_scan):
                    last_scan = int(ts)
            avg = (latency_sum / latency_n) if latency_n else 0.0
            return DashboardSnapshot(
                product="Caju AI — llm-guardrails-lite",
                uptime_seconds=round(time.time() - self._started_at, 1),
                totals=dict(totals),
                entity_counts=dict(entities),
                avg_latency_ms=round(avg, 2),
                recent_events=events[:50],
                last_scan_at_ms=last_scan,
            )


stats_store = StatsStore()