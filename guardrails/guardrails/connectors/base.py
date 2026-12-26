"""Connector contract for pluggable sub-guardrail backends."""

from __future__ import annotations

from abc import abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Literal, Optional

from guardrails.agents.base import AgentPermission, AgentResult, SubGuardrailAgent


@dataclass
class ConnectorConfig:
    id: str
    type: str
    enabled: bool = True
    mode: Literal["in_process", "http"] = "in_process"
    description: str = ""
    permissions: List[str] = field(default_factory=list)
    options: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ConnectorHealth:
    id: str
    status: Literal["ok", "degraded", "down"]
    detail: str = ""


class BaseConnector(SubGuardrailAgent):
    """A connector is a SubGuardrailAgent with health + typed config."""

    connector_type: str = "base"

    def __init__(self, config: ConnectorConfig) -> None:
        self.config = config
        self.id = config.id
        self.description = config.description or f"Connector {config.id}"
        self.permissions = [
            AgentPermission(p) if not isinstance(p, AgentPermission) else p
            for p in (config.permissions or [])
        ] or [AgentPermission.READ_ONLY]

    def health(self) -> ConnectorHealth:
        return ConnectorHealth(id=self.id, status="ok", detail="ready")

    @abstractmethod
    def run(self, ctx, focus: str | None = None) -> AgentResult:  # type: ignore[override]
        raise NotImplementedError