"""Compatibility shim — prefer guardrails.catalog."""

from __future__ import annotations

from guardrails.catalog import DETECTORS, OWASP_CATEGORIES, catalog_payload, load_coverage

# Back-compat shapes used by older tests/docs
MODULES = DETECTORS
MODULE_BY_ID = {d.id: d for d in DETECTORS}


def feature_for(agent_id: str) -> str | None:
    return agent_id if agent_id in MODULE_BY_ID else None


def modules_for(input_type: str) -> list:
    stage = "input" if input_type == "request" else "output"
    return [d for d in DETECTORS if d.stage in (stage, "both")]


def owasp_coverage_rows() -> list[dict]:
    coverage = load_coverage()
    cats = coverage.get("categories") or []
    if cats:
        return cats
    return [
        {
            "id": f"{c['id']}:2026",
            "name": c["name"],
            "status": "not covered",
            "modules": [d.id for d in DETECTORS if c["id"] in d.owasp],
        }
        for c in OWASP_CATEGORIES
    ]


OWASP_COVERAGE = owasp_coverage_rows()

__all__ = [
    "MODULES",
    "MODULE_BY_ID",
    "OWASP_COVERAGE",
    "catalog_payload",
    "feature_for",
    "modules_for",
]
