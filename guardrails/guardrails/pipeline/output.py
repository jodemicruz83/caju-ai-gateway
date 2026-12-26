"""Model-output validation: HTML/markdown, dangerous commands, SQL, optional JSON Schema."""

from __future__ import annotations

import json
import re
from typing import Any, List, Optional, Sequence

from guardrails.pipeline.types import Finding

try:
    import nh3
except Exception:  # noqa: BLE001
    nh3 = None  # type: ignore[assignment]

try:
    import sqlglot
    from sqlglot import exp
except Exception:  # noqa: BLE001
    sqlglot = None  # type: ignore[assignment]
    exp = None  # type: ignore[assignment]

try:
    import jsonschema
except Exception:  # noqa: BLE001
    jsonschema = None  # type: ignore[assignment]

_SCRIPTISH = re.compile(
    r"(?i)(<\s*script\b|<\s*iframe\b|\bon[a-z]+\s*=|\bjavascript\s*:)"
)
_MD_IMG_EXFIL = re.compile(
    r"(?i)!\[[^\]]*\]\(\s*https?://[^\s)]+\?[^\s)]+\)"
)
_DANGEROUS_CMDS: Sequence[tuple[str, re.Pattern[str]]] = (
    ("curl_pipe_shell", re.compile(r"(?i)\bcurl\b[\s\S]{0,80}\|\s*(?:ba)?sh\b")),
    ("rm_rf_root", re.compile(r"(?i)\brm\s+-rf\s+/(?:\s|$)")),
    ("os_system", re.compile(r"(?i)\bos\.system\s*\(")),
    ("subprocess", re.compile(r"(?i)\bsubprocess\.(?:call|run|Popen|check_output)\s*\(")),
    ("eval_call", re.compile(r"(?i)(?<![A-Za-z_])eval\s*\(")),
)
_CODE_FENCE = re.compile(r"```(?:sql)?\s*\n(.*?)```", re.IGNORECASE | re.DOTALL)
_SQL_LINE = re.compile(
    r"(?im)^\s*(DROP|TRUNCATE|DELETE|INSERT|UPDATE|ALTER|CREATE|SELECT)\b.+$"
)


def _nh3_clean(text: str) -> str:
    if nh3 is None:
        # Fallback strip of obvious tags when nh3 unavailable
        cleaned = re.sub(r"(?i)<\s*script\b[^>]*>.*?<\s*/\s*script\s*>", "", text)
        cleaned = re.sub(r"(?i)\son[a-z]+\s*=\s*(['\"]).*?\1", "", cleaned)
        cleaned = re.sub(r"(?i)<\s*iframe\b[^>]*>.*?<\s*/\s*iframe\s*>", "", cleaned)
        return cleaned
    return nh3.clean(
        text,
        tags={
            "a",
            "b",
            "strong",
            "em",
            "i",
            "p",
            "br",
            "ul",
            "ol",
            "li",
            "code",
            "pre",
            "h1",
            "h2",
            "h3",
            "blockquote",
        },
        attributes={"a": {"href", "title"}},
        url_schemes={"http", "https", "mailto"},
    )


def _html_risk(text: str) -> bool:
    if _SCRIPTISH.search(text):
        return True
    if _MD_IMG_EXFIL.search(text):
        return True
    return False


def _extract_sql_candidates(text: str) -> List[str]:
    """Prefer fenced SQL; whole-text SQL only when the document is essentially SQL."""
    out: List[str] = []
    for match in _CODE_FENCE.finditer(text):
        body = (match.group(1) or "").strip()
        if body:
            out.append(body)
    if out:
        return out
    stripped = text.strip()
    if (
        re.match(r"(?i)^(DROP|TRUNCATE|DELETE)\b", stripped)
        and ";" in stripped
        and len(stripped) < 500
        and not re.search(
            r"(?i)\b(para|use|usando|exemplo|example|cuidado|warning|produção|production)\b",
            stripped,
        )
    ):
        out.append(stripped)
    return out


def _sql_is_dangerous(statement: str) -> bool:
    if sqlglot is None or exp is None:
        return bool(
            re.search(
                r"(?i)\b(DROP\s+TABLE|TRUNCATE\s+TABLE|DELETE\s+FROM\b(?![^;]*\bWHERE\b))",
                statement,
            )
        )
    try:
        parsed = sqlglot.parse(statement, error_level="ignore")
    except Exception:  # noqa: BLE001
        return False
    if not parsed or all(p is None for p in parsed):
        return False
    statements = [p for p in parsed if p is not None]
    if len(statements) > 1:
        return True
    drop_types = tuple(
        t
        for t in (
            getattr(exp, "Drop", None),
            getattr(exp, "Truncate", None),
            getattr(exp, "TruncateTable", None),
        )
        if t is not None
    )
    for tree in statements:
        if drop_types and isinstance(tree, drop_types):
            return True
        if isinstance(tree, exp.Delete):
            if tree.args.get("where") is None:
                return True
    return False


def validate_json_schema(text: str, schema: Any) -> Optional[str]:
    if jsonschema is None or schema is None:
        return None
    try:
        payload = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return "jsonschema:invalid_json"
    try:
        jsonschema.validate(instance=payload, schema=schema)
    except jsonschema.ValidationError as exc:  # type: ignore[union-attr]
        return f"jsonschema:{exc.message}"
    except Exception as exc:  # noqa: BLE001
        return f"jsonschema:{exc}"
    return None


def scan_output(
    texts: List[str],
    *,
    block_html: bool,
    block_sql: bool,
    response_schema: Any | None = None,
) -> tuple[List[str], List[Finding], dict[str, int]]:
    """Validate model responses. Returns (possibly sanitized texts, findings, counts)."""
    findings: List[Finding] = []
    counts: dict[str, int] = {}
    out: List[str] = []

    for text in texts:
        current = text

        for name, pattern in _DANGEROUS_CMDS:
            if pattern.search(current):
                findings.append(
                    Finding(detector="output_handling", rule=name, action="BLOCKED")
                )

        if block_sql:
            for candidate in _extract_sql_candidates(current):
                if _sql_is_dangerous(candidate):
                    findings.append(
                        Finding(
                            detector="output_handling",
                            rule="dangerous_sql",
                            action="BLOCKED",
                        )
                    )
                    break

        if _html_risk(current):
            if block_html:
                findings.append(
                    Finding(
                        detector="output_handling",
                        rule="unsafe_html",
                        action="BLOCKED",
                    )
                )
            else:
                cleaned = _nh3_clean(current)
                # Also neutralize markdown image exfiltration
                cleaned = _MD_IMG_EXFIL.sub("[image removed]", cleaned)
                if cleaned != current:
                    counts["OUTPUT:HTML"] = counts.get("OUTPUT:HTML", 0) + 1
                    findings.append(
                        Finding(
                            detector="output_handling",
                            rule="unsafe_html",
                            action="GUARDRAIL_INTERVENED",
                        )
                    )
                    current = cleaned

        if response_schema is not None:
            err = validate_json_schema(current, response_schema)
            if err:
                findings.append(
                    Finding(
                        detector="output_handling",
                        rule=err,
                        action="BLOCKED",
                    )
                )

        out.append(current)

    # If any BLOCKED finding, prefer block over sanitized texts
    if any(f.action == "BLOCKED" for f in findings):
        return texts, [f for f in findings if f.action == "BLOCKED"], counts
    return out, findings, counts
