"""H2 — excessive consumption: size and per-key request limits, answered with HTTP 429."""

from __future__ import annotations

import math
import os
import threading
import time
from collections import defaultdict, deque
from typing import Any, Deque, Dict, List, Optional, Tuple

from fastapi import HTTPException, Request

from guardrails.managed.store import guardrail_store
from guardrails.pipeline import anomaly as anomaly_mod
from guardrails.rate_limit import rate_limiter

REASON = "excessive_consumption"

PORTKEY_WEBHOOK_ENDPOINT = "/v1/portkey/webhook"


def portkey_max_input_chars() -> int:
    return int(os.environ.get("CAJU_PORTKEY_MAX_INPUT_CHARS", "250000"))


def builtin_max_chars_for_endpoint(endpoint: str | None) -> int:
    if endpoint == PORTKEY_WEBHOOK_ENDPOINT:
        return portkey_max_input_chars()
    return anomaly_mod.anomaly_tracker.max_chars


def consumption_error(
    limit_kind: str,
    detail: str,
    retry_after: int,
    *,
    guardrail: Optional[str] = None,
    **extra: Any,
) -> HTTPException:
    body: Dict[str, Any] = {"reason": REASON, "limit": limit_kind, "message": detail, **extra}
    if guardrail:
        body["guardrail"] = guardrail
    return HTTPException(
        status_code=429,
        detail=body,
        headers={"Retry-After": str(max(1, int(retry_after)))},
    )


class KeyRateLimiter:
    """Sliding one-minute window per (guardrail, server-side identity)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: Dict[Tuple[str, str], Deque[float]] = defaultdict(deque)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()

    def hit(self, scope: str, identity: str, limit: int, window: float = 60.0) -> Optional[int]:
        """Count the request; return Retry-After seconds when over the limit, else None."""
        now = time.monotonic()
        with self._lock:
            bucket = self._hits[(scope, identity)]
            while bucket and bucket[0] <= now - window:
                bucket.popleft()
            if len(bucket) >= limit:
                return max(1, math.ceil(bucket[0] + window - now))
            bucket.append(now)
            return None


key_rate_limiter = KeyRateLimiter()


def resolve_requested(body: Any, tenant_id: str) -> List[Dict[str, Any]]:
    """Requested guardrails (top-level or in additional_provider_specific_params) + always-on ones."""
    requested = getattr(body, "guardrails", None)
    if requested is None:
        raw = (getattr(body, "additional_provider_specific_params", None) or {}).get("guardrails")
        requested = [str(x) for x in raw] if isinstance(raw, list) else None
    try:
        selected = guardrail_store.resolve(tenant_id, requested or [])
    except KeyError as exc:
        raise HTTPException(
            status_code=404, detail=f"guardrail not found: {exc.args[0]}"
        ) from exc
    seen = {g["id"] for g in selected}
    selected += [g for g in guardrail_store.always_on(tenant_id) if g["id"] not in seen]
    return selected


def check_consumption(
    request: Request,
    body: Any,
    selected: List[Dict[str, Any]],
    *,
    rate_identity: str | None = None,
    endpoint: str | None = None,
) -> None:
    texts = getattr(body, "texts", None) or []
    size = sum(len(t) for t in texts)

    # 1. Limits configured on managed "Caju Limites de Consumo" guardrails.
    identity = rate_identity or rate_limiter.client_key(request)
    for g in selected:
        if g["provider"] != "caju_limits" or g["mode"] == "logging_only":
            continue
        if g["mode"] == "post_call" and getattr(body, "input_type", "request") != "response":
            continue
        if g["mode"] == "pre_call" and getattr(body, "input_type", "request") != "request":
            continue
        cfg = g.get("config") or {}
        max_chars = cfg.get("max_chars")
        if max_chars and size > int(max_chars):
            raise consumption_error(
                "max_chars",
                f"request size {size} characters exceeds limit of {max_chars}",
                1,
                guardrail=g["name"],
                size=size,
                max_chars=int(max_chars),
            )
        rpm = cfg.get("requests_per_minute")
        if rpm:
            retry = key_rate_limiter.hit(g["id"], identity, int(rpm))
            if retry is not None:
                raise consumption_error(
                    "requests_per_minute",
                    f"more than {rpm} requests per minute for this API key",
                    retry,
                    guardrail=g["name"],
                    requests_per_minute=int(rpm),
                )

    # 2. Built-in size limit (CAJU_MAX_CHARS), measured on the original input, before
    #    normalization can shrink it. Requests only: legitimate long answers are not blocked.
    if getattr(body, "input_type", "request") == "request":
        default_max = builtin_max_chars_for_endpoint(endpoint)
        if size > default_max:
            raise consumption_error(
                "max_chars",
                f"request size {size} characters exceeds limit of {default_max}",
                1,
                size=size,
                max_chars=default_max,
            )
