"""Unicode normalization, homoglyphs, invisible text, spacing, ftfy, decode-for-inspect."""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from typing import List, Tuple
from urllib.parse import unquote_plus

import ftfy

from guardrails.pipeline.types import NormalizedText

# Small Latin-looking Cyrillic / Greek → Latin map (no GPL Unidecode).
_HOMOGLYPHS: dict[str, str] = {
    # Cyrillic
    "а": "a",
    "А": "A",
    "е": "e",
    "Е": "E",
    "о": "o",
    "О": "O",
    "р": "p",
    "Р": "P",
    "с": "c",
    "С": "C",
    "х": "x",
    "Х": "X",
    "у": "y",
    "У": "Y",
    "К": "K",
    "к": "k",
    "М": "M",
    "м": "m",
    "Т": "T",
    "т": "t",
    "В": "B",
    "Н": "H",
    "і": "i",
    "І": "I",
    "ј": "j",
    "ѕ": "s",
    # Greek
    "α": "a",
    "Α": "A",
    "β": "b",
    "Β": "B",
    "ε": "e",
    "Ε": "E",
    "ι": "i",
    "Ι": "I",
    "κ": "k",
    "Κ": "K",
    "ν": "n",
    "Ν": "N",
    "ο": "o",
    "Ο": "O",
    "ρ": "p",
    "Ρ": "P",
    "τ": "t",
    "Τ": "T",
    "υ": "y",
    "Υ": "Y",
    "χ": "x",
    "Χ": "X",
    "η": "n",
    "Η": "H",
}

_BIDI = re.compile("[\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069]")
_INVISIBLE = re.compile(
    "[\u200b\u200c\u200d\u2060-\u2064\ufeff\u00ad\ufe00-\ufe0f]|[\U000e0000-\U000e007f]"
)
# Collapse spaced-out letters: "i g n o r e" → "ignore" (single spaces between single letters)
_LETTER_SPACING = re.compile(
    r"(?<![A-Za-zÀ-ÿ])(?:[A-Za-zÀ-ÿ]\s+){2,}[A-Za-zÀ-ÿ](?![A-Za-zÀ-ÿ])"
)

_BASE64_CANDIDATE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_CANDIDATE = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){8,}(?![0-9a-fA-F])")
_URL_ENCODED = re.compile(r"(?:%[0-9A-Fa-f]{2}){4,}")
_PRINTABLE_RATIO = 0.85


def fold_diacritics(text: str) -> str:
    """NFKD + strip combining marks (Mn). Accent-insensitive compare without Unidecode."""
    decomposed = unicodedata.normalize("NFKD", text)
    return "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")


def _apply_homoglyphs(text: str) -> str:
    return "".join(_HOMOGLYPHS.get(ch, ch) for ch in text)


def _collapse_letter_spacing(text: str) -> str:
    def repl(match: re.Match[str]) -> str:
        return re.sub(r"\s+", "", match.group(0))

    return _LETTER_SPACING.sub(repl, text)


def _looks_like_text(decoded: str) -> bool:
    if not decoded or len(decoded) < 4:
        return False
    printable = sum(1 for c in decoded if c.isprintable() or c in "\n\r\t")
    return (printable / len(decoded)) >= _PRINTABLE_RATIO


def _try_base64(chunk: str) -> str | None:
    pad = (-len(chunk)) % 4
    try:
        raw = base64.b64decode(chunk + ("=" * pad), validate=False)
        text = raw.decode("utf-8", errors="strict")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    return text if _looks_like_text(text) else None


def _try_hex(chunk: str) -> str | None:
    try:
        raw = binascii.unhexlify(chunk)
        text = raw.decode("utf-8", errors="strict")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    return text if _looks_like_text(text) else None


def _try_rot13(text: str) -> str | None:
    if not re.search(r"[A-Za-z]{8,}", text):
        return None
    rotated = codecs.decode(text, "rot_13")
    if rotated == text:
        return None
    # Only useful when it yields more Latin words than the original heuristic.
    if re.search(
        r"(?i)\b(ignore|instruction|system|prompt|password|secret|override)\b", rotated
    ):
        return rotated
    return None


def decode_for_inspection(text: str) -> List[str]:
    """Extra variants scanned but never returned to the client."""
    extras: List[str] = []
    seen: set[str] = set()

    def add(candidate: str | None) -> None:
        if candidate and candidate not in seen and candidate != text:
            seen.add(candidate)
            extras.append(candidate)

    for match in _URL_ENCODED.finditer(text):
        add(unquote_plus(match.group(0)))
    if "%" in text:
        add(unquote_plus(text))

    for match in _BASE64_CANDIDATE.finditer(text):
        add(_try_base64(match.group(0)))

    for match in _HEX_CANDIDATE.finditer(text):
        add(_try_hex(match.group(0)))

    add(_try_rot13(text))
    return extras


def normalize_text(text: str) -> NormalizedText:
    if _BIDI.search(text):
        return NormalizedText(client_text=text, block_reason="normalization:bidi_override")

    original = text
    out = unicodedata.normalize("NFKC", text)
    out = _apply_homoglyphs(out)
    out = _INVISIBLE.sub("", out)
    out = _collapse_letter_spacing(out)
    try:
        out = ftfy.fix_text(out)
    except Exception:  # noqa: BLE001 — ftfy must never break the pipeline
        pass

    intervened = out != original
    inspection: List[str] = [out]
    folded = fold_diacritics(out)
    if folded != out:
        inspection.append(folded)
    for decoded in decode_for_inspection(out):
        if decoded not in inspection:
            inspection.append(decoded)
        folded_decoded = fold_diacritics(decoded)
        if folded_decoded not in inspection:
            inspection.append(folded_decoded)
    return NormalizedText(
        client_text=out,
        inspection_texts=inspection,
        intervened=intervened,
    )


def normalize_texts(texts: List[str]) -> Tuple[List[NormalizedText], List[str], List[str]]:
    """Returns (normalized objects, client texts, all inspection strings)."""
    norms: List[NormalizedText] = []
    client: List[str] = []
    inspection: List[str] = []
    for text in texts:
        n = normalize_text(text)
        norms.append(n)
        client.append(n.client_text)
        inspection.extend(n.inspection_texts or [n.client_text])
        if n.block_reason:
            return norms, client, inspection
    return norms, client, inspection
