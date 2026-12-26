"""Minimal HTTP client for the OWASP suite (no secrets in the repository)."""

from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.request

BASE = os.environ.get("CAJU_OWASP_BASE_URL", "http://127.0.0.1:8765").rstrip("/")
_RAW_AUTH = os.environ.get("CAJU_OWASP_BASIC_AUTH", "")
_API_KEY = os.environ.get("CAJU_OWASP_API_KEY", "")


def _headers() -> dict[str, str]:
    headers = {"content-type": "application/json"}
    if _API_KEY:
        headers["authorization"] = (
            _API_KEY if _API_KEY.lower().startswith("bearer ") else f"Bearer {_API_KEY}"
        )
    elif _RAW_AUTH:
        token = (
            _RAW_AUTH
            if _RAW_AUTH.lower().startswith("basic ")
            else "Basic " + base64.b64encode(_RAW_AUTH.encode()).decode()
        )
        headers["authorization"] = token
    return headers


def req(path: str, body: dict | None = None) -> tuple[int, dict | str]:
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(
        BASE + path,
        data=data,
        method="POST" if data else "GET",
        headers=_headers(),
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as resp:
            return resp.status, json.load(resp)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()[:300]