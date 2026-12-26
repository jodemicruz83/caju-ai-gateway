"""Tenant signup, API keys, quotas, and scan accounting."""

from __future__ import annotations

import hashlib
import hmac
import os
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

import httpx

from guardrails.cloud.billing import record_scan
from guardrails.cloud.plans import plan_or_default
from guardrails.cloud.store import Store

ScanFn = Callable[[List[str], str, str, str], Dict[str, Any]]
ForwardFn = Callable[[str, str, Dict[str, Any]], Dict[str, Any]]


@dataclass
class Tenant:
    org_id: str
    project_id: str
    plan: str
    profile: str
    residency: str
    key_id: str


def pepper() -> str:
    return os.environ.get("CAJU_KEY_PEPPER", "dev-pepper-not-for-production")


def hash_key(raw: str) -> str:
    return hmac.new(pepper().encode(), raw.encode(), hashlib.sha256).hexdigest()


def new_api_key() -> str:
    return "caju_live_" + uuid.uuid4().hex


class CloudService:
    def __init__(self, store: Store, scanner: ScanFn, forwarder: Optional[ForwardFn] = None) -> None:
        self.store = store
        self.scanner = scanner
        self.forwarder = forwarder or _default_forward

    def signup(self, name: str, email: str, residency: str = "br", plan: str = "community_cloud") -> dict:
        if residency not in ("br", "eu", "us"):
            raise ValueError("residency must be br, eu, or us")
        chosen = plan_or_default(plan)
        now = datetime.now(timezone.utc).isoformat()
        org_id = uuid.uuid4().hex
        project_id = uuid.uuid4().hex
        raw_key = new_api_key()
        key_id = uuid.uuid4().hex
        self.store.create_organization(
            org_id=org_id,
            name=name,
            email=email,
            plan=chosen["id"],
            residency=residency,
            created_at=now,
        )
        self.store.create_project(
            project_id=project_id,
            org_id=org_id,
            name="default",
            profile="lgpd",
            features_json="{}",
            created_at=now,
        )
        self.store.create_api_key(
            key_id=key_id,
            org_id=org_id,
            project_id=project_id,
            name="default",
            key_hash=hash_key(raw_key),
            key_prefix=raw_key[:16],
            revoked=0,
            created_at=now,
        )
        return {
            "org_id": org_id,
            "project_id": project_id,
            "plan": chosen,
            "residency": residency,
            "profile": "lgpd",
            "api_key": raw_key,
            "api_key_hint": "A chave completa só aparece nesta resposta.",
        }

    def authenticate(self, raw_key: str) -> Tenant:
        row = self.store.lookup_api_key(hash_key(raw_key))
        if not row or int(row["revoked"]):
            raise PermissionError("invalid api key")
        return Tenant(
            org_id=row["org_id"],
            project_id=row["project_id"],
            plan=row["plan"],
            profile=row["profile"],
            residency=row["residency"],
            key_id=row["key_id"],
        )

    def set_profile(self, tenant: Tenant, profile: str) -> dict:
        if profile not in ("lgpd", "gdpr", "strict"):
            raise ValueError("unknown profile")
        self.store.update_project_profile(tenant.project_id, tenant.org_id, profile)
        return {"project_id": tenant.project_id, "profile": profile}

    def usage(self, tenant: Tenant) -> dict:
        limits = plan_or_default(tenant.plan)
        scans = self.store.count_usage_since(tenant.org_id, _month_start_epoch())
        return {
            "org_id": tenant.org_id,
            "project_id": tenant.project_id,
            "plan": limits,
            "residency": tenant.residency,
            "profile": tenant.profile,
            "scans_this_month": scans,
            "scans_remaining": max(0, int(limits["monthly_scans"]) - scans),
        }

    def scan(self, tenant: Tenant, texts: List[str], input_type: str) -> dict:
        self._enforce_quota(tenant)
        started = time.perf_counter()
        outcome = self.scanner(texts, input_type, tenant.profile, tenant.org_id)
        latency_ms = (time.perf_counter() - started) * 1000
        self._record(tenant, str(outcome.get("action") or "NONE"), input_type, latency_ms)
        record_scan(self.store, tenant.org_id, 1)
        return {
            "action": outcome.get("action") or "NONE",
            "texts": outcome.get("texts") if outcome.get("action") == "GUARDRAIL_INTERVENED" else None,
            "blocked_reason": outcome.get("blocked_reason"),
            "agents_run": outcome.get("agents") or [],
            "residency": tenant.residency,
            "profile": tenant.profile,
        }

    def proxy_chat(
        self,
        tenant: Tenant,
        body: Dict[str, Any],
        upstream_base: str,
        upstream_key: str,
    ) -> dict:
        messages = body.get("messages") or []
        texts = [_message_text(m) for m in messages if _message_text(m)]
        pre = self.scan(tenant, texts, "request")
        if pre["action"] == "BLOCKED":
            return {"blocked": True, "guardrail": pre, "upstream": None}
        if pre["action"] == "GUARDRAIL_INTERVENED" and pre.get("texts"):
            body = _apply_masked_messages(body, pre["texts"])
        upstream = self.forwarder(upstream_base, upstream_key, body)
        content = _assistant_text(upstream)
        if content:
            post = self.scan(tenant, [content], "response")
            if post["action"] == "BLOCKED":
                return {"blocked": True, "guardrail": post, "upstream": None}
            if post["action"] == "GUARDRAIL_INTERVENED" and post.get("texts"):
                upstream = _replace_assistant(upstream, post["texts"][0])
        return {"blocked": False, "guardrail": pre, "upstream": upstream}

    def _enforce_quota(self, tenant: Tenant) -> None:
        # MVP is guardrail-only: cloud scan quotas/RPM stay in code but do not block.
        if os.environ.get("CAJU_ENFORCE_QUOTA", "").strip().lower() not in (
            "1",
            "true",
            "yes",
        ):
            return
        limits = plan_or_default(tenant.plan)
        now = time.time()
        if self.store.count_usage_since(tenant.org_id, _month_start_epoch()) >= int(
            limits["monthly_scans"]
        ):
            raise RuntimeError("monthly scan quota exceeded")
        if self.store.count_usage_since(tenant.org_id, now - 60) >= int(limits["rpm"]):
            raise RuntimeError("rate limit exceeded")

    def _record(self, tenant: Tenant, action: str, input_type: str, latency_ms: float) -> None:
        limits = plan_or_default(tenant.plan)
        now = time.time()
        cutoff = now - int(limits["audit_days"]) * 86400
        self.store.purge_usage_before(tenant.org_id, cutoff)
        self.store.add_usage_event(
            event_id=uuid.uuid4().hex,
            org_id=tenant.org_id,
            project_id=tenant.project_id,
            action=action,
            input_type=input_type,
            latency_ms=latency_ms,
            created_at=datetime.now(timezone.utc).isoformat(),
            created_epoch=now,
        )


def _month_start_epoch() -> float:
    now = datetime.now(timezone.utc)
    start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    return start.timestamp()


def _message_text(message: Dict[str, Any]) -> str:
    content = message.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, dict) and isinstance(block.get("text"), str):
                parts.append(block["text"])
        return "\n".join(parts)
    return ""


def _assistant_text(payload: Dict[str, Any]) -> str:
    choices = payload.get("choices") or []
    if not choices:
        return ""
    message = choices[0].get("message") or {}
    content = message.get("content")
    return content if isinstance(content, str) else ""


def _apply_masked_messages(body: Dict[str, Any], texts: List[str]) -> Dict[str, Any]:
    cloned = dict(body)
    messages = [dict(m) for m in body.get("messages") or []]
    index = 0
    for message in messages:
        if _message_text(message) and index < len(texts):
            message["content"] = texts[index]
            index += 1
    cloned["messages"] = messages
    return cloned


def _replace_assistant(payload: Dict[str, Any], text: str) -> Dict[str, Any]:
    cloned = dict(payload)
    choices = [dict(c) for c in payload.get("choices") or []]
    if choices:
        message = dict(choices[0].get("message") or {})
        message["content"] = text
        choices[0]["message"] = message
        cloned["choices"] = choices
    return cloned


def _default_forward(upstream_base: str, upstream_key: str, body: Dict[str, Any]) -> Dict[str, Any]:
    url = upstream_base.rstrip("/") + "/chat/completions"
    safe_body = {k: v for k, v in body.items() if k != "caju"}
    response = httpx.post(
        url,
        json=safe_body,
        headers={"Authorization": f"Bearer {upstream_key}"},
        timeout=60.0,
    )
    response.raise_for_status()
    data = response.json()
    return data if isinstance(data, dict) else {"raw": data}
