"""Behavioral anomaly only: size, burst, control-character density. No content rules."""

from __future__ import annotations

import os
import re
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Deque, Dict, List

from guardrails.pipeline.types import Finding

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


@dataclass
class _TenantStats:
    timestamps: Deque[float] = field(default_factory=lambda: deque(maxlen=400))


class AnomalyTracker:
    def __init__(
        self,
        *,
        max_chars: int | None = None,
        burst_per_minute: int | None = None,
        control_density: float = 0.02,
    ) -> None:
        self.max_chars = max_chars or int(os.environ.get("CAJU_MAX_CHARS", "24000"))
        self.burst_per_minute = burst_per_minute or int(
            os.environ.get("CAJU_BURST_PER_MINUTE", "60")
        )
        self.control_density = control_density
        self._lock = threading.RLock()
        self._stats: Dict[str, _TenantStats] = defaultdict(_TenantStats)

    def scan(
        self,
        texts: List[str],
        *,
        tenant_id: str,
        input_type: str,
        max_chars: int | None = None,
    ) -> List[Finding]:
        # Never block legitimate model responses on behavioral signals alone.
        if input_type == "response":
            return []

        blob = "\n".join(texts)
        length = len(blob)
        findings: List[Finding] = []
        char_limit = max_chars if max_chars is not None else self.max_chars

        if length > char_limit:
            findings.append(
                Finding(
                    detector="anomaly",
                    rule="excessive_size",
                    action="BLOCKED",
                    evidence={"length": length, "max_chars": char_limit},
                )
            )

        now = time.time()
        with self._lock:
            stats = self._stats[tenant_id or "default"]
            stats.timestamps.append(now)
            cutoff = now - 60.0
            while stats.timestamps and stats.timestamps[0] < cutoff:
                stats.timestamps.popleft()
            burst = len(stats.timestamps)

        if burst >= self.burst_per_minute:
            findings.append(
                Finding(
                    detector="anomaly",
                    rule="burst",
                    action="BLOCKED",
                    evidence={"burst_rpm": burst},
                )
            )

        if length >= 20:
            controls = len(_CONTROL.findall(blob))
            density = controls / length
            if density >= self.control_density:
                findings.append(
                    Finding(
                        detector="anomaly",
                        rule="control_density",
                        action="BLOCKED",
                        evidence={"density": round(density, 4)},
                    )
                )

        return findings


anomaly_tracker = AnomalyTracker()
