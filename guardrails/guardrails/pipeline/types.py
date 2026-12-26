"""Shared pipeline types."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Literal, Optional


Action = Literal["NONE", "BLOCKED", "GUARDRAIL_INTERVENED"]


@dataclass
class Finding:
    detector: str
    rule: str
    action: Action = "BLOCKED"
    span_start: Optional[int] = None
    span_end: Optional[int] = None
    replacement: Optional[str] = None
    evidence: Dict[str, object] = field(default_factory=dict)


@dataclass
class NormalizedText:
    """Client-facing text plus extra strings only used for scanning."""

    client_text: str
    inspection_texts: List[str] = field(default_factory=list)
    block_reason: Optional[str] = None
    intervened: bool = False


@dataclass
class ScanOutcome:
    action: Action
    texts: List[str]
    blocked_reason: Optional[str] = None
    entity_counts: Dict[str, int] | None = None
    deciding_detector: Optional[str] = None
