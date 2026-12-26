"""Sub-guardrail agent contract (Caju AI)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Literal, Optional


class AgentPermission(str, Enum):
    READ_ONLY = "read_only"
    MUTATE_TEXT = "mutate_text"
    ENFORCE_BLOCK = "enforce_block"


@dataclass
class AgentContext:
    texts: List[str]
    input_type: Literal["request", "response"]
    profile: str
    tenant_id: str = "default"
    app_id: str = "default"
    model: str = "fake-llm"
    litellm_call_id: Optional[str] = None
    litellm_trace_id: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AgentResult:
    agent_id: str
    action: Literal["NONE", "BLOCKED", "GUARDRAIL_INTERVENED"]
    texts: List[str]
    blocked_reason: Optional[str] = None
    evidence: Dict[str, Any] = field(default_factory=dict)
    latency_ms: float = 0.0


@dataclass
class ToolSpec:
    name: str
    description: str
    permissions: List[AgentPermission]
    parameters: Dict[str, Any]


class SubGuardrailAgent(ABC):
    id: str
    description: str
    permissions: List[AgentPermission]

    def tool_spec(self) -> ToolSpec:
        return ToolSpec(
            name=self.id,
            description=self.description,
            permissions=self.permissions,
            parameters={
                "type": "object",
                "properties": {
                    "focus": {
                        "type": "string",
                        "description": "Optional focus hint from the SLM router",
                    }
                },
            },
        )

    @abstractmethod
    def run(self, ctx: AgentContext, focus: str | None = None) -> AgentResult:
        raise NotImplementedError