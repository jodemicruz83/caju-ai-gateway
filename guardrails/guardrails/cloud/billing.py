"""Stripe metered billing stub. Never sends card data or prompts."""

from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone

from guardrails.cloud.store import Store


def record_scan(store: Store, org_id: str, scans: int = 1) -> dict:
    """Persist a meter event. If STRIPE_API_KEY is set, mark it configured and do not call Stripe."""
    status = "stubbed"
    if os.environ.get("STRIPE_API_KEY"):
        status = "configured_not_sent"
    event = {
        "id": uuid.uuid4().hex,
        "org_id": org_id,
        "scans": scans,
        "stripe_status": status,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    store.add_billing_event(
        event_id=event["id"],
        org_id=event["org_id"],
        scans=event["scans"],
        stripe_status=event["stripe_status"],
        created_at=event["created_at"],
    )
    return event
