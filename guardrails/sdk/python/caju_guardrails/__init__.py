"""Thin client for the Caju AI Guardrails hosted API."""

from __future__ import annotations

from typing import Any

import httpx


class CajuGuardrails:
    def __init__(self, api_key: str, base_url: str = "http://127.0.0.1:8770") -> None:
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")

    def scan(self, texts: list[str], input_type: str = "request") -> dict[str, Any]:
        response = httpx.post(
            f"{self.base_url}/v1/scan",
            json={"texts": texts, "input_type": input_type},
            headers={"Authorization": f"Bearer {self.api_key}"},
            timeout=30.0,
        )
        response.raise_for_status()
        data = response.json()
        return data if isinstance(data, dict) else {"raw": data}
