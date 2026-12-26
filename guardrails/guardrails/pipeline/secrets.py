"""Secret detection via detect-secrets plugins + gitleaks-style rules. Default: mask."""

from __future__ import annotations

import re
from typing import List, Sequence, Tuple

from guardrails.pipeline.types import Finding

# Custom rules inspired by gitleaks (patterns only; not a gitleaks dependency).
_CUSTOM: Sequence[tuple[str, re.Pattern[str]]] = (
    ("AWS_KEY", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b")),
    ("STRIPE_KEY", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:gh[pousr]_|github_pa[t]_)[A-Za-z0-9_]{20,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    (
        "JWT",
        re.compile(
            r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"
        ),
    ),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    (
        "CONNECTION_STRING",
        re.compile(
            r"(?i)\b(?:"
            r"postgres(?:ql)?://[^\s]+:[^\s]+@[^\s]+|"
            r"mongodb(?:\+srv)?://[^\s]+:[^\s]+@[^\s]+|"
            r"Server\s*=\s*[^;]+;.*?Password\s*=\s*[^;]+|"
            r"mysql://[^\s]+:[^\s]+@[^\s]+"
            r")"
        ),
    ),
    (
        "PASSWORD_ASSIGN",
        re.compile(
            r"(?i)(?:\bsenha\s*:\s*|\bpassword\s*=\s*)(['\"]?)[^\s'\"]{4,}\1"
        ),
    ),
    ("OPENAI_KEY", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
)

# High-entropy plugins false-positive on normal prose — exclude them.
_SKIP_SECRET_TYPES = {
    "Base64 High Entropy String",
    "Hex High Entropy String",
    "BASE64_HIGH_ENTROPY_STRING",
    "HEX_HIGH_ENTROPY_STRING",
}


def _detect_secrets_hits(text: str) -> List[Tuple[str, int, int, str]]:
    """Run detect-secrets plugins in-memory (no baseline file)."""
    hits: List[Tuple[str, int, int, str]] = []
    try:
        from detect_secrets.core.scan import scan_line
        from detect_secrets.settings import transient_settings
    except Exception:  # noqa: BLE001
        return hits

    # Prefer named cloud/token plugins; avoid high-entropy catch-alls.
    settings = {
        "plugins_used": [
            {"name": "AWSKeyDetector"},
            {"name": "ArtifactoryDetector"},
            {"name": "AzureStorageKeyDetector"},
            {"name": "GitHubTokenDetector"},
            {"name": "JwtTokenDetector"},
            {"name": "MailchimpDetector"},
            {"name": "NpmDetector"},
            {"name": "PrivateKeyDetector"},
            {"name": "SendGridDetector"},
            {"name": "SlackDetector"},
            {"name": "SoftlayerDetector"},
            {"name": "StripeDetector"},
            {"name": "TwilioKeyDetector"},
        ]
    }

    try:
        with transient_settings(settings):
            for secret in scan_line(text):
                secret_type = getattr(secret, "type", None) or "DETECT_SECRETS"
                if str(secret_type) in _SKIP_SECRET_TYPES:
                    continue
                label = str(secret_type).upper().replace(" ", "_")
                value = getattr(secret, "secret_value", None) or ""
                if value and value in text:
                    start = text.index(value)
                    hits.append((label, start, start + len(value), value))
                else:
                    hits.append((label, 0, 0, ""))
    except Exception:  # noqa: BLE001
        return hits
    return hits


def find_secrets(text: str) -> List[Tuple[str, int, int]]:
    """Return list of (label, start, end) for masking."""
    spans: List[Tuple[str, int, int]] = []
    for label, pattern in _CUSTOM:
        for match in pattern.finditer(text):
            spans.append((label, match.start(), match.end()))

    for label, start, end, _value in _detect_secrets_hits(text):
        if end > start:
            spans.append((label, start, end))

    spans.sort(key=lambda s: (s[1], -(s[2] - s[1])))
    merged: List[Tuple[str, int, int]] = []
    for label, start, end in spans:
        if merged and start < merged[-1][2]:
            continue
        merged.append((label, start, end))
    return merged


def mask_secrets(text: str) -> tuple[str, dict[str, int]]:
    spans = find_secrets(text)
    if not spans:
        return text, {}
    counts: dict[str, int] = {}
    out = text
    for label, start, end in sorted(spans, key=lambda s: -s[1]):
        placeholder = f"<SECRET:{label}>"
        out = out[:start] + placeholder + out[end:]
        counts[f"SECRET:{label}"] = counts.get(f"SECRET:{label}", 0) + 1
    return out, counts


def scan_secrets(
    texts: List[str],
    *,
    block: bool,
) -> tuple[List[str], List[Finding], dict[str, int]]:
    """Mask secrets in-place (or emit block findings when block=True)."""
    findings: List[Finding] = []
    counts: dict[str, int] = {}
    out_texts: List[str] = []

    for text in texts:
        spans = find_secrets(text)
        if not spans:
            out_texts.append(text)
            continue
        if block:
            labels = sorted({s[0] for s in spans})
            findings.append(
                Finding(
                    detector="secrets",
                    rule=",".join(labels),
                    action="BLOCKED",
                )
            )
            out_texts.append(text)
            for label, _, _ in spans:
                counts[f"SECRET:{label}"] = counts.get(f"SECRET:{label}", 0) + 1
        else:
            masked, local = mask_secrets(text)
            out_texts.append(masked)
            for k, v in local.items():
                counts[k] = counts.get(k, 0) + v
            findings.append(
                Finding(
                    detector="secrets",
                    rule=",".join(sorted({s[0] for s in spans})),
                    action="GUARDRAIL_INTERVENED",
                )
            )
    return out_texts, findings, counts
