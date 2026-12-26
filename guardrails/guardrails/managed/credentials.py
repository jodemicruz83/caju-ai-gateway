"""Reject raw secrets in managed guardrail config payloads (env var names are OK)."""

from __future__ import annotations

from typing import Any

AWS_FORBIDDEN_KEYS = frozenset(
    {
        "access_key",
        "access_key_id",
        "aws_access_key_id",
        "aws_secret_access_key",
        "secret_key",
        "secret_access_key",
        "session_token",
        "aws_session_token",
        "credentials",
        "api_key",
    }
)

HTTP_FORBIDDEN_KEYS = frozenset(
    {
        "api_key",
        "token",
        "secret",
        "password",
        "authorization",
        "hub_token",
    }
)


def reject_aws_credential_keys(data: Any) -> None:
    if not isinstance(data, dict):
        return
    for key in data:
        low = str(key).lower()
        if low in AWS_FORBIDDEN_KEYS or "credential" in low:
            raise ValueError(f"AWS credentials must not appear in guardrail config: {key}")
        if low.endswith("_secret") or low.startswith("secret_"):
            raise ValueError(f"AWS credentials must not appear in guardrail config: {key}")


def reject_http_secret_keys(data: Any) -> None:
    if not isinstance(data, dict):
        return
    for key in data:
        low = str(key).lower()
        if low in HTTP_FORBIDDEN_KEYS:
            raise ValueError(f"Secrets must not appear in guardrail config: {key}")
        if low != "auth_header_env" and ("apikey" in low or low.endswith("_token")):
            raise ValueError(f"Secrets must not appear in guardrail config: {key}")