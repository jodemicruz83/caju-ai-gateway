"""Predefined regex patterns offered by the content filter, grouped for the UI."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Callable, Dict, List, Optional

from guardrails.pipeline.secrets import _CUSTOM as _SECRET_RULES
from guardrails.validation import is_valid_cnpj, is_valid_cpf

MAX_REGEX_LEN = 500
_NESTED_QUANTIFIER = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,\d*\})")


def luhn_ok(raw: str) -> bool:
    digits = [int(c) for c in raw if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


VALIDATORS: Dict[str, Callable[[str], bool]] = {
    "cpf": is_valid_cpf,
    "cnpj": is_valid_cnpj,
    "luhn": luhn_ok,
}


@dataclass(frozen=True)
class PatternSpec:
    id: str
    label: str
    group: str
    regex: str
    description: str
    example: str
    validator: Optional[str] = None
    flags: int = 0


G_PII = "Brazil PII"
G_SECRETS = "Secrets"
G_NET = "Network"

_SECRET_LABELS = {
    "AWS_KEY": ("AWS access key", "AKIA" + "IOSFODNN7EXAMPLE"),
    "GOOGLE_API_KEY": ("Google API key", "AIza" + "A" * 35),
    "STRIPE_KEY": ("Stripe key", "sk_live_" + "a1B2c3D4e5F6g7H8"),
    "GITHUB_TOKEN": ("GitHub token", "gh" + "p_" + "a" * 36),
    "SLACK_TOKEN": ("Slack token", "xoxb-1234567890-abcdef"),
    "JWT": ("JWT", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk"),
    "PRIVATE_KEY": ("Private key (PEM)", "-----BEGIN RSA PRIVATE KEY-----"),
    "CONNECTION_STRING": ("Connection string with password", "postgres://user:pass@host/db"),
    "PASSWORD_ASSIGN": ("Plaintext password (senha: / password=)", "senha: abc12345"),
    "OPENAI_KEY": ("API key (sk-...)", "sk-" + "a" * 24),
}

PATTERNS: List[PatternSpec] = [
    PatternSpec(
        "BR_CPF", "CPF", G_PII, r"(?<!\d)\d{3}\.?\d{3}\.?\d{3}-?\d{2}(?!\d)",
        "CPF with valid check digits", "529.982.247-25", validator="cpf",
    ),
    PatternSpec(
        "BR_CNPJ", "CNPJ", G_PII, r"(?<!\d)\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}(?!\d)",
        "CNPJ with valid check digits", "11.222.333/0001-81", validator="cnpj",
    ),
    PatternSpec(
        "BR_RG", "RG", G_PII, r"(?<![\w.])\d{1,2}\.\d{3}\.\d{3}-[\dXx](?!\w)",
        "RG in the format 12.345.678-9", "12.345.678-9",
    ),
    PatternSpec(
        "BR_PHONE", "Phone (BR)", G_PII,
        r"(?<!\d)(?:\+55\s?)?(?:\(\d{2}\)\s?|\d{2}\s)9?\d{4}[-\s]?\d{4}(?!\d)",
        "Landline or mobile with area code", "(11) 91234-5678",
    ),
    PatternSpec(
        "EMAIL_ADDRESS", "Email", G_PII, r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}",
        "Email address", "bob@example.com",
    ),
    PatternSpec(
        "CREDIT_CARD", "Credit card", G_PII, r"(?<!\d)(?:\d[ -]?){13,19}(?<![ -])(?!\d)",
        "13–19 digits that pass the Luhn check", "4111 1111 1111 1111", validator="luhn",
    ),
    PatternSpec(
        "BR_CEP", "CEP", G_PII, r"(?<!\d)\d{5}-\d{3}(?!\d)", "CEP format 01310-100", "01310-100",
    ),
    PatternSpec(
        "PIX_RANDOM_KEY", "Random PIX key", G_PII,
        r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
        "Random PIX key (UUID)", "123e4567-e89b-12d3-a456-426614174000",
    ),
    PatternSpec(
        "BR_PLATE", "Vehicle plate", G_PII, r"\b[A-Z]{3}-?\d[A-Z0-9]\d{2}\b",
        "Legacy or Mercosul plate", "ABC1D23",
    ),
]

for _label, _rx in _SECRET_RULES:
    _name, _example = _SECRET_LABELS.get(_label, (_label.replace("_", " ").title(), ""))
    PATTERNS.append(
        PatternSpec(_label, _name, G_SECRETS, _rx.pattern, "Gitleaks-style rule", _example, flags=_rx.flags & ~re.UNICODE)
    )

PATTERNS += [
    PatternSpec(
        "IP_ADDRESS", "IPv4 address", G_NET,
        r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])",
        "IPv4", "203.0.113.7",
    ),
    PatternSpec(
        "IPV6_ADDRESS", "IPv6 address", G_NET, r"\b(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{1,4}\b",
        "IPv6", "2001:db8::1",
    ),
    PatternSpec(
        "URL", "URL", G_NET, r"https?://[^\s<>\"']+", "http/https links", "https://example.com/a",
    ),
]

BY_ID: Dict[str, PatternSpec] = {p.id: p for p in PATTERNS}


def catalog() -> List[dict]:
    return [
        {
            "id": p.id, "label": p.label, "group": p.group, "regex": p.regex,
            "description": p.description, "example": p.example, "validator": p.validator,
        }
        for p in PATTERNS
    ]


def validate_custom_regex(pattern: str) -> Optional[str]:
    """Return an error message when the regex is unsafe or invalid, else None."""
    if not pattern or len(pattern) > MAX_REGEX_LEN:
        return f"regex is empty or longer than {MAX_REGEX_LEN} characters"
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        return f"invalid regex: {exc}"
    if compiled.search(""):
        return "regex must not match empty text"
    if _NESTED_QUANTIFIER.search(pattern):
        return "nested quantifiers (ReDoS risk) are not allowed"
    return None


@lru_cache(maxsize=512)
def compile_regex(pattern: str, flags: int = 0) -> "re.Pattern[str]":
    return re.compile(pattern, flags)