"""Control-plane quota limits per organization plan."""

from __future__ import annotations

from typing import Dict


PLANS: Dict[str, dict] = {
    "community_cloud": {
        "name": "Cloud Start",
        "monthly_scans": 10_000,
        "rpm": 30,
        "audit_days": 7,
        "finops": False,
        "sso": False,
    },
    "team": {
        "name": "Cloud Team",
        "monthly_scans": 100_000,
        "rpm": 120,
        "audit_days": 30,
        "finops": True,
        "sso": False,
    },
    "enterprise": {
        "name": "Enterprise",
        "monthly_scans": 10_000_000,
        "rpm": 600,
        "audit_days": 365,
        "finops": True,
        "sso": True,
    },
}


def plan_or_default(plan_id: str) -> dict:
    base = PLANS.get(plan_id) or PLANS["community_cloud"]
    return {"id": plan_id if plan_id in PLANS else "community_cloud", **base}
