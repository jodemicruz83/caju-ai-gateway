"""In-memory rate limiter keyed by server-side identity (auth hash or client IP)."""

from __future__ import annotations

import hashlib
import os
import threading
import time
from collections import defaultdict, deque
from typing import Deque, Dict, Tuple

from fastapi import HTTPException, Request


def parse_limit(spec: str | None = None) -> Tuple[int, float]:
    """Parse '120/minute' → (120, 60.0)."""
    raw = (spec or os.environ.get("CAJU_RATE_LIMIT") or "120/minute").strip().lower()
    try:
        count_s, period_s = raw.split("/", 1)
        count = int(count_s)
    except ValueError as exc:
        raise ValueError(f"invalid CAJU_RATE_LIMIT: {raw}") from exc
    period_s = period_s.strip()
    if period_s in ("minute", "min", "m"):
        window = 60.0
    elif period_s in ("second", "sec", "s"):
        window = 1.0
    elif period_s in ("hour", "h"):
        window = 3600.0
    else:
        window = 60.0
    return count, window


class RateLimiter:
    def __init__(self, spec: str | None = None) -> None:
        self.limit, self.window = parse_limit(spec)
        self._lock = threading.Lock()
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()

    def client_key(self, request: Request) -> str:
        auth = request.headers.get("authorization") or request.headers.get("x-api-key")
        if auth:
            digest = hashlib.sha256(auth.encode("utf-8")).hexdigest()[:32]
            return f"key:{digest}"
        if os.environ.get("CAJU_TRUST_PROXY") == "1":
            xff = request.headers.get("x-forwarded-for")
            if xff:
                return f"ip:{xff.split(',')[0].strip()}"
        host = request.client.host if request.client else "unknown"
        return f"ip:{host}"

    def check(self, request: Request) -> None:
        self.check_key(self.client_key(request))

    def check_key(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            bucket = self._hits[key]
            cutoff = now - self.window
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.limit:
                raise HTTPException(status_code=429, detail="rate limit exceeded")
            bucket.append(now)


rate_limiter = RateLimiter()
