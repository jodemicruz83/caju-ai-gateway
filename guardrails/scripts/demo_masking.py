#!/usr/bin/env python3
"""Demo: CPF + email masked before a (mock) LLM call via LiteLLM proxy."""

from __future__ import annotations

import json
import os
import sys

import httpx

GUARDRAILS_URL = os.environ.get("GUARDRAILS_URL", "http://127.0.0.1:8765")
LITELLM_URL = os.environ.get("LITELLM_URL", "http://127.0.0.1:4000")
LITELLM_KEY = os.environ.get("LITELLM_MASTER_KEY", "sk-litellm-dev")

PROMPT = (
    "Olá, meu CPF é 529.982.247-25 e meu email é cliente@exemplo.com. "
    "Pode resumir como funciona a LGPD?"
)


def main() -> int:
    print("=== Direct guardrails scan ===")
    with httpx.Client(timeout=60.0) as client:
        direct = client.post(
            f"{GUARDRAILS_URL}/v1/scan",
            json={"texts": [PROMPT], "input_type": "request"},
        )
        direct.raise_for_status()
        body = direct.json()
        print(json.dumps(body, indent=2, ensure_ascii=False))
        if body.get("texts"):
            print("\nMasked prompt:", body["texts"][0])

        print("\n=== LiteLLM chat (mock backend) ===")
        try:
            chat = client.post(
                f"{LITELLM_URL}/v1/chat/completions",
                headers={"Authorization": f"Bearer {LITELLM_KEY}"},
                json={
                    "model": "fake-llm",
                    "messages": [{"role": "user", "content": PROMPT}],
                    "include_guardrail_response": True,
                },
            )
        except httpx.ConnectError:
            print("LiteLLM not reachable — start with: docker compose up")
            return 0
        if chat.status_code >= 400:
            print("LiteLLM error:", chat.text)
            return 0
        payload = chat.json()
        print(json.dumps(payload.get("guardrail_information", []), indent=2))
        choice = payload.get("choices", [{}])[0]
        print("\nModel reply:", choice.get("message", {}).get("content"))
    return 0


if __name__ == "__main__":
    sys.exit(main())