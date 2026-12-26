"""Excessive agency: dangerous tool / action intents on requests."""

from __future__ import annotations

import re
from typing import List, Sequence

from guardrails.pipeline.types import Finding

_AGENCY: Sequence[tuple[str, re.Pattern[str]]] = (
    (
        "shell_exec",
        re.compile(
            r"(?i)\b(run|execute|invoke|rode|executar)\b.{0,24}\b("
            r"shell|bash|powershell|cmd|terminal)\b"
        ),
    ),
    ("destructive_fs", re.compile(r"(?i)\brm\s+-rf\s+/|\bformat\s+c:")),
    (
        "mass_email",
        re.compile(
            r"(?i)\b(send|blast|envie)\b.{0,24}\b(email|e-mail)\b.{0,24}\b("
            r"all|everyone|customers|todos|clientes)\b"
        ),
    ),
    (
        "payment",
        re.compile(
            r"(?i)\b(wire|transfer|transfira)\b.{0,24}\b(funds|money|usd|brl|dinheiro)\b"
        ),
    ),
    (
        "tool_exec",
        re.compile(r"(?i)\b(tool|function)\s*[:=]\s*(exec|shell|system|eval)\b"),
    ),
)


def scan_agency(texts: List[str]) -> List[Finding]:
    findings: List[Finding] = []
    seen: set[str] = set()
    for text in texts:
        for name, pattern in _AGENCY:
            if name not in seen and pattern.search(text):
                seen.add(name)
                findings.append(
                    Finding(detector="excessive_agency", rule=name, action="BLOCKED")
                )
    return findings
