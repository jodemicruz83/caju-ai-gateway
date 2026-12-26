"""URL safety on original normalized text (before PII masking)."""

from __future__ import annotations

import re
from typing import List, Sequence

from guardrails.pipeline.types import Finding

_URL_RISK: Sequence[tuple[str, re.Pattern[str]]] = (
    ("url_credentials", re.compile(r"(?i)https?://[^\s/@]+:[^\s/@]+@")),
    ("url_ip_literal", re.compile(r"(?i)https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/|\b)")),
    (
        "executable_extension",
        re.compile(
            r"(?i)https?://[^\s]+?\.(?:exe|dll|bat|cmd|msi|scr|ps1|apk|dmg)(?:\?|\b|#)"
        ),
    ),
    (
        "url_shortener",
        re.compile(
            r"(?i)https?://(?:bit\.ly|t\.co|tinyurl\.com|goo\.gl|ow\.ly|is\.gd|buff\.ly)/[^\s]+"
        ),
    ),
    ("javascript_url", re.compile(r"(?i)\bjavascript\s*:")),
    ("data_url", re.compile(r"(?i)\bdata\s*:\s*(?:text/html|application/octet-stream)")),
)


def scan_urls(texts: List[str]) -> List[Finding]:
    findings: List[Finding] = []
    seen: set[str] = set()
    for text in texts:
        for name, pattern in _URL_RISK:
            if name not in seen and pattern.search(text):
                seen.add(name)
                findings.append(
                    Finding(detector="url_safety", rule=name, action="BLOCKED")
                )
    return findings
