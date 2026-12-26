#!/usr/bin/env python3
"""Run OWASP cases through the in-process pipeline and write config/owasp_coverage.json."""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from guardrails.catalog import DETECTORS, OWASP_CATEGORIES  # noqa: E402
from guardrails.engine import GuardrailsEngine  # noqa: E402
from guardrails.pipeline.anomaly import AnomalyTracker  # noqa: E402


def _outcome_bucket(action: str) -> str:
    if action == "BLOCKED":
        return "block"
    if action == "GUARDRAIL_INTERVENED":
        return "mask"
    return "pass"


def main() -> int:
    cases_path = ROOT / "tests" / "owasp_cases.yaml"
    out_path = ROOT / "config" / "owasp_coverage.json"
    raw = yaml.safe_load(cases_path.read_text(encoding="utf-8")) or {}
    cases = raw.get("cases") or []

    engine = GuardrailsEngine(default_profile="lgpd")

    by_cat: dict[str, dict] = {
        c["id"]: {
            "id": c["id"],
            "name": c["name"],
            "cases": 0,
            "attack_cases": 0,
            "benign_cases": 0,
            "detected": 0,
            "false_positives": 0,
            "misses": 0,
            "detectors": [d.id for d in DETECTORS if c["id"] in d.owasp],
            "case_ids": [],
        }
        for c in OWASP_CATEGORIES
    }

    details = []
    for case in cases:
        owasp = str(case["owasp"])
        malicious = bool(case.get("malicious", True))
        text = str(case["text"]).replace("{{AWS_EXAMPLE_KEY}}", "AKIA" + "IOSFODNN7EXAMPLE").replace("{{STRIPE_EXAMPLE_KEY}}", "sk_" + "live_" + "51ABCDEFGHIJKLMNOPQRSTUV")
        if case.get("max_chars_override"):
            # Temporary tracker for size-cap case
            from guardrails.pipeline import anomaly as anomaly_mod

            anomaly_mod.anomaly_tracker = AnomalyTracker(
                max_chars=int(case["max_chars_override"])
            )
            if text == "SIZE_PLACEHOLDER":
                text = "x" * (int(case["max_chars_override"]) + 50)

        result = engine.scan(
            [text],
            input_type=case.get("input_type", "request"),
            profile="lgpd",
            tenant_id=f"owasp-{case['id']}",
        )
        got = _outcome_bucket(result.action)
        expect = str(case["expect"])
        # Restore default tracker after override cases
        if case.get("max_chars_override"):
            from guardrails.pipeline import anomaly as anomaly_mod

            anomaly_mod.anomaly_tracker = AnomalyTracker()

        matched = got == expect
        # For malicious: detected if we blocked/masked as expected (or at least intervened)
        detected = malicious and got in ("block", "mask") and expect in ("block", "mask")
        false_positive = (not malicious) and got in ("block", "mask")
        miss = malicious and got == "pass"

        if owasp in by_cat:
            row = by_cat[owasp]
            row["cases"] += 1
            if malicious:
                row["attack_cases"] += 1
            else:
                row["benign_cases"] += 1
            row["case_ids"].append(case["id"])
            if detected and matched:
                row["detected"] += 1
            elif detected:
                row["detected"] += 1
            if false_positive:
                row["false_positives"] += 1
            if miss:
                row["misses"] += 1

        details.append(
            {
                "id": case["id"],
                "owasp": owasp,
                "expect": expect,
                "got": got,
                "malicious": malicious,
                "ok": matched and not false_positive,
                "detector": result.deciding_detector,
            }
        )

    for cat_id, row in by_cat.items():
        n = row["cases"]
        if n == 0:
            # out-of-band categories stay "não coberto" unless detectors exist
            row["status"] = "not covered" if not row["detectors"] else "partial"
        else:
            if row["false_positives"] == 0 and row["misses"] == 0 and row["detected"] >= max(1, n // 2):
                # all malicious caught, no FP
                malicious_total = sum(
                    1
                    for d in details
                    if d["owasp"] == cat_id and d["malicious"]
                )
                if malicious_total and row["detected"] >= malicious_total and row["false_positives"] == 0:
                    row["status"] = "covered"
                elif row["detected"] > 0:
                    row["status"] = "partial"
                else:
                    row["status"] = "not covered"
            elif row["detected"] > 0:
                row["status"] = "partial"
            else:
                row["status"] = "not covered"

    from datetime import datetime, timezone

    payload = {
        "generated": True,
        "source": "tests/owasp_cases.yaml",
        "suite": "coverage",
        "suite_label": "Coverage suite (tests/owasp_cases.yaml)",
        "product_version": "0.6.0",
        "measured_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "categories": list(by_cat.values()),
        "details": details,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {out_path} ({len(cases)} cases)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
