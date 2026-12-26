"""Sensitive data (health + special categories) heuristic recognizer."""

from __future__ import annotations

import re

from presidio_analyzer import Pattern, PatternRecognizer

_HEALTH = re.compile(
    r"\b(?:diagnóstico|diagnostico|diagnosis|medication|medicamento|prescription|"
    r"exam(?:ination)?|exame|patient|paciente|prontuário|prontuario|"
    r"hypertension|diabetes|câncer|cancer)\b",
    re.IGNORECASE,
)


class SensitiveDataRecognizer(PatternRecognizer):
    PATTERNS = [
        Pattern(
            "health context",
            r"(?:patient|paciente)\s+[\wÀ-ú]{2,30}\s+(?:has|tem|with|com)\s+[\wÀ-ú]{3,40}",
            0.55,
        ),
        Pattern(
            "diagnosis line",
            r"(?:diagnóstico|diagnosis)\s*:\s*[\wÀ-ú][\wÀ-ú\s,.-]{3,60}",
            0.6,
        ),
    ]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="SENSITIVE_DATA",
            patterns=self.PATTERNS,
            supported_language="en",
            name="SensitiveDataRecognizer",
        )