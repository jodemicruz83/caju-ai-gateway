"""Self-hosted Guardrails AI (guardrails-api) HTTP integration."""

from __future__ import annotations

import logging
import os
import time
from typing import Any, Dict, List, Literal, Optional, Tuple
from urllib.parse import urljoin

import httpx

from guardrails.managed.platform_services import materialize_guardrails_ai_config

_log = logging.getLogger("guardrails.guardrails_ai")

FailMode = Literal["open", "closed"]
OnFail = Literal["exception", "fix", "filter", "refrain", "noop"]


def _timeout_sec(timeout_ms: int) -> float:
    return max(200, min(15_000, int(timeout_ms))) / 1000.0


def _auth_header(cfg: Dict[str, Any]) -> Dict[str, str]:
    env_name = (cfg.get("auth_header_env") or "").strip()
    if not env_name:
        return {}
    token = os.environ.get(env_name, "").strip()
    if not token:
        return {}
    return {"Authorization": f"Bearer {token}"}


def _map_validation(
    payload: Dict[str, Any],
    *,
    on_fail: OnFail,
    original: str,
) -> Tuple[str, Optional[str], bool, str]:
    passed = payload.get("validation_passed")
    if passed is None:
        passed = payload.get("valid", True)
    validated = payload.get("validated_output") or payload.get("output")
    if isinstance(validated, dict):
        validated = validated.get("text") or validated.get("content")
    summary = ""
    errors = payload.get("errors") or payload.get("validation_summaries") or []
    if errors and not summary:
        summary = f"guardrails_ai:{errors[0] if isinstance(errors[0], str) else 'validation'}"

    if passed is True or passed == "true":
        return "NONE", None, False, summary

    if on_fail in {"exception", "refrain"}:
        return "BLOCKED", None, False, summary or "guardrails_ai:blocked"
    if on_fail in {"fix", "filter"} and validated is not None:
        return "MASKED", str(validated), True, summary or "guardrails_ai:fixed"
    if on_fail == "noop":
        return "NONE", None, False, summary or "guardrails_ai:noop"
    return "BLOCKED", None, False, summary or "guardrails_ai:blocked"


def apply_guardrails_ai(
    cfg: Dict[str, Any],
    texts: List[str],
    *,
    mode: str,
    input_type: str,
) -> Tuple[List[str], Optional[str], Dict[str, int], bool, float, str]:
    if mode == "pre_call" and input_type != "request":
        return texts, None, {}, False, 0.0, ""
    if mode == "post_call" and input_type != "response":
        return texts, None, {}, False, 0.0, ""
    if mode not in {"pre_call", "post_call", "during_call", "logging_only"}:
        return texts, None, {}, False, 0.0, ""

    cfg = materialize_guardrails_ai_config(cfg)
    if cfg.get("enabled") is False:
        return texts, None, {}, False, 0.0, "guardrails_ai:disabled"

    base = str(cfg.get("endpoint_url") or "").strip().rstrip("/")
    guard_name = str(cfg.get("guard_name") or "").strip()
    endpoint_mode = str(cfg.get("endpoint_mode") or "validate")
    validators: List[str] = list(cfg.get("validators") or [])
    on_fail: OnFail = cfg.get("on_fail") or "exception"
    timeout = _timeout_sec(int(cfg.get("timeout_ms", 3000)))
    fail_mode: FailMode = cfg.get("fail_mode") or "open"
    headers = {"Content-Type": "application/json", **_auth_header(cfg)}

    out_texts: List[str] = []
    total_counts: Dict[str, int] = {}
    block_rule: Optional[str] = None
    intervened = False
    summaries: List[str] = []
    started = time.perf_counter()

    try:
        with httpx.Client(timeout=timeout) as client:
            for text in texts:
                if endpoint_mode == "openai_proxy":
                    url = urljoin(base + "/", f"guards/{guard_name}/openai/v1/chat/completions")
                    body: Dict[str, Any] = {
                        "model": guard_name,
                        "messages": [{"role": "user", "content": text}],
                    }
                else:
                    url = urljoin(base + "/", f"guards/{guard_name}/validate")
                    body = {"text": text, "llm_output": text}
                if validators:
                    body["validators"] = validators
                resp = client.post(url, json=body, headers=headers)
                resp.raise_for_status()
                payload = resp.json()
                kind, modified, step_intervened, summary = _map_validation(
                    payload, on_fail=on_fail, original=text
                )
                if on_fail == "noop" and payload.get("validation_passed") is False:
                    total_counts["guardrails_ai_audit"] = total_counts.get("guardrails_ai_audit", 0) + 1
                if summary:
                    summaries.append(summary)
                if kind == "BLOCKED":
                    block_rule = summary or "guardrails_ai:blocked"
                    total_counts["guardrails_ai_blocked"] = total_counts.get("guardrails_ai_blocked", 0) + 1
                    out_texts.append(text)
                    break
                if kind == "MASKED" and modified is not None:
                    intervened = True
                    total_counts["guardrails_ai_masked"] = total_counts.get("guardrails_ai_masked", 0) + 1
                    out_texts.append(modified)
                elif step_intervened:
                    intervened = True
                    out_texts.append(modified or text)
                else:
                    out_texts.append(text)
    except (httpx.HTTPError, OSError, ValueError) as exc:
        latency = (time.perf_counter() - started) * 1000
        _log.warning("guardrails-ai call failed (%s): %s", fail_mode, exc)
        counts = {"guardrails_ai_error": 1, "guardrails_ai_latency_ms": int(round(latency))}
        if fail_mode == "closed":
            return texts, "guardrails_ai_error", counts, False, latency, "guardrails_ai_error"
        return texts, None, counts, False, latency, "guardrails_ai_error:open"

    latency = (time.perf_counter() - started) * 1000
    total_counts["guardrails_ai_latency_ms"] = int(round(latency))
    detail = ";".join(dict.fromkeys(summaries))
    if block_rule:
        return texts, block_rule, total_counts, False, latency, detail
    if intervened and len(out_texts) == len(texts):
        return out_texts, None, total_counts, True, latency, detail
    return out_texts if out_texts else texts, None, total_counts, False, latency, detail