"""NVIDIA NeMo Guardrails (IORails) HTTP integration — Checks API or OpenAI gateway."""

from __future__ import annotations

import logging
import os
import time
from typing import Any, Dict, List, Literal, Optional, Tuple
from urllib.parse import urljoin

import httpx

from guardrails.managed.platform_services import materialize_nemo_config

_log = logging.getLogger("guardrails.nemo")

FailMode = Literal["open", "closed"]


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


def _classify_checks(payload: Dict[str, Any]) -> Tuple[str, Optional[str], str]:
    """Return kind NONE|BLOCKED|MASKED and optional modified text."""
    checks = payload.get("checks") or payload.get("results") or []
    modified: Optional[str] = None
    blocked_rule: Optional[str] = None
    for chk in checks:
        if not isinstance(chk, dict):
            continue
        status = str(chk.get("status") or chk.get("result") or "").lower()
        name = str(chk.get("name") or chk.get("rail") or chk.get("id") or "check")
        if status in {"blocked", "block", "fail", "failed"}:
            blocked_rule = f"nemo:{name}"
            break
        if status in {"anonymized", "masked", "modified", "filtered"}:
            modified = chk.get("modified_text") or chk.get("output") or chk.get("text")
            if isinstance(modified, dict):
                modified = modified.get("text")
    if blocked_rule:
        return "BLOCKED", None, blocked_rule
    if modified is not None:
        return "MASKED", str(modified), "nemo:modified"
    return "NONE", None, ""


def apply_nemo_guardrails(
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

    cfg = materialize_nemo_config(cfg)
    if cfg.get("enabled") is False:
        return texts, None, {}, False, 0.0, "nemo:disabled"

    base = str(cfg.get("endpoint_url") or "").strip().rstrip("/")
    config_id = str(cfg.get("config_id") or "").strip()
    api_mode = str(cfg.get("api_mode") or "checks_api")
    rails: List[str] = list(cfg.get("rails") or [])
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
                if api_mode == "openai_gateway":
                    url = urljoin(base + "/", "v1/chat/completions")
                    body: Dict[str, Any] = {
                        "model": config_id or "nemo-guardrails",
                        "messages": [{"role": "user", "content": text}],
                    }
                    if rails:
                        body["rails"] = rails
                    resp = client.post(url, json=body, headers=headers)
                else:
                    url = urljoin(base + "/", "v1/checks")
                    body = {
                        "config_id": config_id,
                        "input": text,
                        "stage": "input" if input_type == "request" else "output",
                    }
                    if rails:
                        body["rails"] = rails
                    resp = client.post(url, json=body, headers=headers)
                resp.raise_for_status()
                payload = resp.json()
                if api_mode == "openai_gateway":
                    choice = (payload.get("choices") or [{}])[0]
                    message = choice.get("message") or {}
                    content = message.get("content")
                    guard = payload.get("guardrails") or payload.get("checks")
                    if guard:
                        kind, modified, summary = _classify_checks({"checks": guard})
                    elif message.get("refusal"):
                        kind, modified, summary = "BLOCKED", None, "nemo:refusal"
                    else:
                        kind = "MASKED" if content and content != text else "NONE"
                        modified = content if kind == "MASKED" else None
                        summary = "nemo:gateway"
                else:
                    kind, modified, summary = _classify_checks(payload)
                if summary:
                    summaries.append(summary)
                if kind == "BLOCKED":
                    block_rule = summary or "nemo:blocked"
                    total_counts["nemo_blocked"] = total_counts.get("nemo_blocked", 0) + 1
                    out_texts.append(text)
                    break
                if kind == "MASKED" and modified is not None:
                    intervened = True
                    total_counts["nemo_masked"] = total_counts.get("nemo_masked", 0) + 1
                    out_texts.append(modified)
                else:
                    out_texts.append(text)
    except (httpx.HTTPError, OSError, ValueError) as exc:
        latency = (time.perf_counter() - started) * 1000
        _log.warning("nemo guardrails call failed (%s): %s", fail_mode, exc)
        counts = {"nemo_error": 1, "nemo_latency_ms": int(round(latency))}
        if fail_mode == "closed":
            return texts, "nemo_error", counts, False, latency, "nemo_error"
        return texts, None, counts, False, latency, "nemo_error:open"

    latency = (time.perf_counter() - started) * 1000
    total_counts["nemo_latency_ms"] = int(round(latency))
    detail = ";".join(dict.fromkeys(summaries))
    if block_rule:
        return texts, block_rule, total_counts, False, latency, detail
    if intervened and len(out_texts) == len(texts):
        return out_texts, None, total_counts, True, latency, detail
    return out_texts if out_texts else texts, None, total_counts, False, latency, detail