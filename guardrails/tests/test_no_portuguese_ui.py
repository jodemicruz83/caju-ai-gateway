"""Fail if user-visible Portuguese strings appear in the monitoring UI or API errors."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DENY = (ROOT / "tests" / "portuguese_ui_denylist.txt").read_text(encoding="utf-8").strip().splitlines()
FRONTEND = ROOT / "frontend" / "src"
API_MODULES = [
    ROOT / "guardrails" / "app.py",
    ROOT / "guardrails" / "tenancy" / "auth.py",
    ROOT / "guardrails" / "consumption.py",
]


def _scan_file(path: Path, allowed_substrings: set[str] | None = None) -> list[str]:
    hits: list[str] = []
    text = path.read_text(encoding="utf-8", errors="replace")
    for term in DENY:
        if not term or term.startswith("#"):
            continue
        if term in (allowed_substrings or set()):
            continue
        if term in text:
            hits.append(f"{path.relative_to(ROOT)}: contains {term!r}")
    return hits


def test_frontend_and_index_have_no_denylist_terms() -> None:
    failures: list[str] = []
    for path in [ROOT / "frontend" / "index.html", *FRONTEND.glob("**/*.{tsx,ts,html}")]:
        if path.name.endswith(".d.ts"):
            continue
        failures.extend(_scan_file(path))
    assert not failures, "\n".join(failures)


def test_monitoring_api_errors_english() -> None:
    failures: list[str] = []
    for path in API_MODULES:
        text = path.read_text(encoding="utf-8")
        for m in re.finditer(r'detail\s*=\s*"([^"]+)"', text):
            msg = m.group(1)
            if any(term in msg for term in DENY if len(term) > 3):
                failures.append(f"{path.name}: {msg}")
    assert not failures, "\n".join(failures)