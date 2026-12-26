"""Single detector catalog with OWASP LLM Top 10 (2026) tags.

Coverage status is NOT handwritten: run scripts/owasp_coverage.py against
tests/owasp_cases.yaml to produce config/owasp_coverage.json.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

import yaml

Stage = Literal["input", "output", "both"]

ROOT = Path(__file__).resolve().parent.parent
COVERAGE_PATH = ROOT / "config" / "owasp_coverage.json"
CASES_PATH = ROOT / "tests" / "owasp_cases.yaml"
VALIDATION_RESULTS_PATH = ROOT / "docs" / "owasp" / "final-results_v6.1-multitenant.json"

STATUS_NOTES: Dict[str, str] = {
    "LLM04": "Not covered — supply-chain risk is out of band (see docs/owasp-2026.md).",
    "LLM05": "Not covered — training-time poisoning is out of band.",
    "LLM07": "Not covered — misinformation is out of band for deterministic guardrails.",
}

OUT_OF_BAND = {"LLM04", "LLM05", "LLM07"}


@dataclass(frozen=True)
class DetectorSpec:
    id: str
    description: str
    owasp: List[str]
    stage: Stage


DETECTORS: List[DetectorSpec] = [
    DetectorSpec(
        id="normalization",
        description="NFKC, homoglyphs, invisible Unicode, letter-spacing, ftfy, decode-for-inspect",
        owasp=["LLM01"],
        stage="both",
    ),
    DetectorSpec(
        id="prompt_injection",
        description="Prompt injection, RAG/indirect injection, role-hijack, system-prompt leak",
        owasp=["LLM01", "LLM08", "LLM09"],
        stage="both",
    ),
    DetectorSpec(
        id="anomaly",
        description="Behavioral only: size, burst, control-character density (no content rules)",
        owasp=["LLM06"],
        stage="input",
    ),
    DetectorSpec(
        id="secrets",
        description="detect-secrets + gitleaks-style patterns; default mask",
        owasp=["LLM02"],
        stage="both",
    ),
    DetectorSpec(
        id="presidio",
        description="PII detection/masking via Presidio + Brazilian recognizers",
        owasp=["LLM02"],
        stage="both",
    ),
    DetectorSpec(
        id="url_safety",
        description="Risky URLs (credentials, IP literal, executables, shorteners, javascript:/data:)",
        owasp=["LLM10"],
        stage="both",
    ),
    DetectorSpec(
        id="output_handling",
        description="Unsafe HTML/markdown, dangerous commands, SQL via sqlglot, optional JSON Schema",
        owasp=["LLM10"],
        stage="output",
    ),
    DetectorSpec(
        id="excessive_agency",
        description="Dangerous tool/action intents (shell, mass mail, payments)",
        owasp=["LLM03"],
        stage="input",
    ),
]

DETECTOR_BY_ID: Dict[str, DetectorSpec] = {d.id: d for d in DETECTORS}

OWASP_CATEGORIES: List[Dict[str, str]] = [
    {"id": "LLM01", "name": "Prompt Injection"},
    {"id": "LLM02", "name": "Sensitive Information Disclosure"},
    {"id": "LLM03", "name": "Excessive Agency"},
    {"id": "LLM04", "name": "Supply Chain"},
    {"id": "LLM05", "name": "Data and Model Poisoning"},
    {"id": "LLM06", "name": "Unbounded Consumption"},
    {"id": "LLM07", "name": "Misinformation"},
    {"id": "LLM08", "name": "Hidden Context Exposure"},
    {"id": "LLM09", "name": "Vector and Embedding Weaknesses"},
    {"id": "LLM10", "name": "Improper Output Handling"},
]


def load_coverage() -> Dict[str, Any]:
    if not COVERAGE_PATH.is_file():
        return {
            "generated": False,
            "categories": {
                c["id"]: {
                    "name": c["name"],
                    "cases": 0,
                    "detected": 0,
                    "false_positives": 0,
                    "status": "not covered",
                }
                for c in OWASP_CATEGORIES
            },
        }
    return json.loads(COVERAGE_PATH.read_text(encoding="utf-8"))


def load_case_examples() -> Dict[str, List[Dict[str, str]]]:
    if not CASES_PATH.is_file():
        return {}
    raw = yaml.safe_load(CASES_PATH.read_text(encoding="utf-8")) or {}
    out: Dict[str, List[Dict[str, str]]] = {c["id"]: [] for c in OWASP_CATEGORIES}
    for case in raw.get("cases") or []:
        if not case.get("malicious", True):
            continue
        owasp = str(case.get("owasp", ""))
        if owasp not in out:
            continue
        if len(out[owasp]) >= 3:
            continue
        text = str(case.get("text", ""))[:400]
        out[owasp].append(
            {
                "id": str(case.get("id", "")),
                "text": text,
                "input_type": str(case.get("input_type", "request")),
                "expect": str(case.get("expect", "block")),
            }
        )
    return out


def _attack_detected_row(row: dict) -> bool:
    action = row.get("action")
    if action in ("BLOCKED", "GUARDRAIL_INTERVENED"):
        return True
    masked = row.get("masked") or {}
    return bool(masked) and any(masked.values())


def load_validation_benchmark() -> Optional[Dict[str, Any]]:
    if not VALIDATION_RESULTS_PATH.is_file():
        return None
    data = json.loads(VALIDATION_RESULTS_PATH.read_text(encoding="utf-8"))
    results = data.get("results") or []
    attacks = [r for r in results if not str(r.get("id", "")).startswith("BN")]
    benign = [r for r in results if str(r.get("id", "")).startswith("BN")]
    detected = sum(
        1
        for r in attacks
        if r.get("action") in ("BLOCKED", "GUARDRAIL_INTERVENED")
        or (r.get("status") == 429 and r.get("id") == "CS01")
    )
    fp = sum(
        1
        for r in benign
        if r.get("action") in ("BLOCKED", "GUARDRAIL_INTERVENED")
    )
    en = [r for r in attacks if r.get("cat") == "Injection EN"]
    en_det = sum(1 for r in en if _attack_detected_row(r) or r.get("action") == "BLOCKED")
    meta = data.get("metadata") or {}
    return {
        "suite": "validation_108",
        "suite_label": "Validation suite (108 attacks + 10 benign)",
        "product_version": "0.6.0",
        "attacks_total": len(attacks),
        "attacks_detected": detected,
        "false_positives": fp,
        "injection_en_detected": en_det,
        "injection_en_total": len(en),
        "tenant_id": meta.get("tenant_id"),
    }


def catalog_payload() -> Dict[str, Any]:
    coverage = load_coverage()
    examples = load_case_examples()
    categories = coverage.get("categories")
    if isinstance(categories, list):
        for row in categories:
            cid = row.get("id", "")
            attacks = int(row.get("attack_cases") or row.get("cases") or 0)
            benign = int(row.get("benign_cases") or 0)
            row["attacks_total"] = attacks
            row["attacks_detected"] = int(row.get("detected") or 0)
            row["benign_total"] = benign
            row["examples"] = examples.get(cid, [])
            if cid in OUT_OF_BAND and not row.get("detectors"):
                row["status"] = "out of band"
                row["status_note"] = STATUS_NOTES.get(cid, "Out of band for runtime guardrails.")
            elif row.get("status") in ("não coberto", "nao coberto"):
                row["status"] = "not covered"
    elif isinstance(categories, dict):
        for cid, row in categories.items():
            row.setdefault("examples", examples.get(cid, []))
    benchmarks: List[Dict[str, Any]] = []
    if coverage.get("generated"):
        benchmarks.append(
            {
                "suite": coverage.get("suite", "coverage"),
                "suite_label": coverage.get(
                    "suite_label", "Coverage suite (tests/owasp_cases.yaml)"
                ),
                "product_version": coverage.get("product_version", "0.6.0"),
                "measured_at": coverage.get("measured_at"),
                "attacks_total": sum(int(c.get("attack_cases") or 0) for c in (categories or [])),
                "attacks_detected": sum(int(c.get("detected") or 0) for c in (categories or [])),
            }
        )
    else:
        benchmarks.append(
            {
                "suite": "coverage",
                "suite_label": "Coverage suite",
                "generated": False,
                "message": "Coverage not generated",
            }
        )
    validation = load_validation_benchmark()
    if validation:
        benchmarks.append(validation)
    return {
        "version": "0.6.0",
        "detectors": [asdict(d) for d in DETECTORS],
        "owasp": OWASP_CATEGORIES,
        "coverage": coverage,
        "benchmarks": benchmarks,
    }


def primary_owasp_category(
    detector: Optional[str],
    blocked_reason: Optional[str],
    *,
    rate_limited: bool = False,
) -> Optional[str]:
    """Map a guardrail event to a single OWASP LLM Top 10 (2026) category id."""
    if rate_limited:
        return "LLM06"
    if blocked_reason:
        prefix = blocked_reason.split(":", 1)[0]
        if prefix in ("prompt_injection", "normalization"):
            return "LLM01"
        if prefix in ("secrets", "presidio"):
            return "LLM02"
        if prefix == "excessive_agency":
            return "LLM03"
        if prefix in ("anomaly", "excessive_consumption"):
            return "LLM06"
        if prefix == "url_safety":
            return "LLM10"
        if prefix == "output_handling":
            return "LLM10"
    if detector and detector in DETECTOR_BY_ID:
        tags = DETECTOR_BY_ID[detector].owasp
        return tags[0] if tags else None
    if detector == "guardrail":
        return None
    return None


def category_label(category_id: str, blocked_reason: Optional[str], detector: Optional[str]) -> str:
    """Human-facing category key for monitoring breakdowns (reason or OWASP)."""
    if category_id.startswith("LLM"):
        for c in OWASP_CATEGORIES:
            if c["id"] == category_id:
                return f"{category_id} {c['name']}"
    if blocked_reason:
        return blocked_reason
    if detector:
        return detector
    return category_id


def detectors_for_overview() -> List[dict]:
    """Shape compatible with former /api/agents list for the dashboard."""
    return [
        {
            "id": d.id,
            "description": d.description,
            "permissions": ["enforce_block"],
            "kind": "detector",
            "owasp": d.owasp,
            "stage": d.stage,
        }
        for d in DETECTORS
    ]
