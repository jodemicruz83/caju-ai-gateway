"""Unified guardrails pipeline: normalize → detectors → policy → action."""

from __future__ import annotations

import time
from typing import Any, Dict, List, Literal, Optional

from guardrails.audit import AuditEvent, emit_audit, new_event_id
from guardrails.features import feature_store
from guardrails.pipeline.agency import scan_agency
from guardrails.pipeline import anomaly as anomaly_mod
from guardrails.pipeline.normalize import normalize_texts
from guardrails.pipeline.output import scan_output
from guardrails.pipeline.pii import PiiEngine
from guardrails.pipeline.prompt_injection import scan_prompt_injection
from guardrails.pipeline.secrets import scan_secrets
from guardrails.pipeline.types import Finding, ScanOutcome
from guardrails.pipeline.url_safety import scan_urls
from guardrails.policy import GuardrailPolicy, load_policy, resolve_profile_path


class GuardrailsEngine:
    def __init__(self, default_profile: str = "lgpd") -> None:
        self.default_profile = default_profile
        self._pii = PiiEngine()

    def _load_profile(self, profile: str) -> GuardrailPolicy:
        return load_policy(resolve_profile_path(profile))

    def scan(
        self,
        texts: List[str],
        *,
        input_type: Literal["request", "response"],
        profile: str | None = None,
        litellm_call_id: str | None = None,
        litellm_trace_id: str | None = None,
        tenant_id: str = "default",
        response_schema: Any = None,
        skip_pipeline_gates: bool = False,
        anomaly_max_chars: int | None = None,
    ) -> ScanOutcome:
        started = time.perf_counter()

        if not skip_pipeline_gates:
            if input_type == "request" and not feature_store.is_enabled(
                "pre_call_enforcement", tenant_id
            ):
                return ScanOutcome(action="NONE", texts=texts, entity_counts={})
            if input_type == "response" and not feature_store.is_enabled(
                "post_call_enforcement", tenant_id
            ):
                return ScanOutcome(action="NONE", texts=texts, entity_counts={})

        settings = feature_store.get()
        resolved_profile = profile or settings.active_profile or self.default_profile
        policy = self._load_profile(resolved_profile)
        entity_counts: Dict[str, int] = {}
        deciding: Optional[str] = None
        intervened = False

        # --- a. Normalization -------------------------------------------------
        norms, client_texts, inspection = normalize_texts(texts)
        for n in norms:
            if n.block_reason:
                return self._finish(
                    action="BLOCKED",
                    texts=texts,
                    blocked_reason=n.block_reason,
                    entity_counts=entity_counts,
                    deciding_detector="normalization",
                    started=started,
                    policy=policy,
                    input_type=input_type,
                    litellm_call_id=litellm_call_id,
                    litellm_trace_id=litellm_trace_id,
                    tenant_id=tenant_id,
                )
            if n.intervened:
                intervened = True
        working = list(client_texts)

        # Scan both client-facing normalized text and decoded inspection variants.
        scan_corpus = list(dict.fromkeys(inspection))

        findings: List[Finding] = []

        # --- b. Deterministic detectors (url_safety BEFORE PII) ---------------
        if feature_store.is_enabled("url_safety", tenant_id):
            url_hits = scan_urls(working)
            findings.extend(url_hits)
            if any(f.action == "BLOCKED" for f in url_hits):
                return self._blocked(
                    url_hits,
                    working,
                    entity_counts,
                    started,
                    policy,
                    input_type,
                    litellm_call_id,
                    litellm_trace_id,
                    tenant_id,
                )

        if feature_store.is_enabled("anomaly_detection", tenant_id):
            findings.extend(
                anomaly_mod.anomaly_tracker.scan(
                    working,
                    tenant_id=tenant_id,
                    input_type=input_type,
                    max_chars=anomaly_max_chars,
                )
            )

        if feature_store.is_enabled("prompt_injection", tenant_id) and policy.injection.enabled:
            inj = scan_prompt_injection(scan_corpus, input_type=input_type)
            if inj and policy.injection.block_on_match:
                findings.extend(inj)

        if feature_store.is_enabled("excessive_agency", tenant_id) and input_type == "request":
            findings.extend(scan_agency(scan_corpus))

        # Output validation before secret masking so SQL/commands stay parseable.
        if feature_store.is_enabled("output_handling", tenant_id) and input_type == "response":
            working, out_findings, out_counts = scan_output(
                working,
                block_html=policy.output.html_action == "block",
                block_sql=policy.output.sql_action == "block",
                response_schema=response_schema,
            )
            findings.extend(out_findings)
            for k, v in out_counts.items():
                entity_counts[k] = entity_counts.get(k, 0) + v
            if any(f.action == "GUARDRAIL_INTERVENED" for f in out_findings):
                intervened = True

        block_hits = [f for f in findings if f.action == "BLOCKED"]
        if block_hits:
            return self._blocked(
                block_hits,
                working,
                entity_counts,
                started,
                policy,
                input_type,
                litellm_call_id,
                litellm_trace_id,
                tenant_id,
            )

        if feature_store.is_enabled("secrets_detection", tenant_id):
            block_secrets = policy.secrets.action == "block"
            working, secret_findings, secret_counts = scan_secrets(
                working, block=block_secrets
            )
            findings.extend(secret_findings)
            for k, v in secret_counts.items():
                entity_counts[k] = entity_counts.get(k, 0) + v
            if any(f.action == "BLOCKED" for f in secret_findings):
                return self._blocked(
                    [f for f in secret_findings if f.action == "BLOCKED"],
                    working,
                    entity_counts,
                    started,
                    policy,
                    input_type,
                    litellm_call_id,
                    litellm_trace_id,
                    tenant_id,
                )
            if any(f.action == "GUARDRAIL_INTERVENED" for f in secret_findings):
                intervened = True

        # PII last so url_safety sees original normalized text.
        pii_texts, pii_counts, pii_block, pii_intervened = self._pii.scan(
            working, policy=policy, tenant_id=tenant_id
        )
        for k, v in pii_counts.items():
            entity_counts[k] = entity_counts.get(k, 0) + v
        if pii_block:
            return self._finish(
                action="BLOCKED",
                texts=texts,
                blocked_reason=pii_block,
                entity_counts=entity_counts,
                deciding_detector="pii",
                started=started,
                policy=policy,
                input_type=input_type,
                litellm_call_id=litellm_call_id,
                litellm_trace_id=litellm_trace_id,
                tenant_id=tenant_id,
            )
        working = pii_texts
        if pii_intervened:
            intervened = True

        action: Literal["NONE", "GUARDRAIL_INTERVENED"] = (
            "GUARDRAIL_INTERVENED" if intervened else "NONE"
        )
        if intervened:
            deciding = next(
                (
                    f.detector
                    for f in findings
                    if f.action == "GUARDRAIL_INTERVENED"
                ),
                "pii" if pii_intervened else "normalization",
            )

        return self._finish(
            action=action,
            texts=working,
            blocked_reason=None,
            entity_counts=entity_counts,
            deciding_detector=deciding,
            started=started,
            policy=policy,
            input_type=input_type,
            litellm_call_id=litellm_call_id,
            litellm_trace_id=litellm_trace_id,
            tenant_id=tenant_id,
        )

    def _blocked(
        self,
        hits: List[Finding],
        texts: List[str],
        entity_counts: Dict[str, int],
        started: float,
        policy: GuardrailPolicy,
        input_type: str,
        litellm_call_id: str | None,
        litellm_trace_id: str | None,
        tenant_id: str,
    ) -> ScanOutcome:
        primary = hits[0]
        reason = f"{primary.detector}:{primary.rule}"
        return self._finish(
            action="BLOCKED",
            texts=texts,
            blocked_reason=reason,
            entity_counts=entity_counts,
            deciding_detector=primary.detector,
            started=started,
            policy=policy,
            input_type=input_type,
            litellm_call_id=litellm_call_id,
            litellm_trace_id=litellm_trace_id,
            tenant_id=tenant_id,
        )

    def _finish(
        self,
        *,
        action: Literal["NONE", "BLOCKED", "GUARDRAIL_INTERVENED"],
        texts: List[str],
        blocked_reason: Optional[str],
        entity_counts: Dict[str, int],
        deciding_detector: Optional[str],
        started: float,
        policy: GuardrailPolicy,
        input_type: str,
        litellm_call_id: str | None,
        litellm_trace_id: str | None,
        tenant_id: str,
    ) -> ScanOutcome:
        latency_ms = (time.perf_counter() - started) * 1000
        if feature_store.is_enabled("audit_logging", tenant_id):
            outcome = (
                "blocked"
                if action == "BLOCKED"
                else ("masked" if action == "GUARDRAIL_INTERVENED" else "none")
            )
            emit_audit(
                AuditEvent(
                    event_id=new_event_id(),
                    timestamp_ms=int(time.time() * 1000),
                    event_type=(
                        "guardrail.block"
                        if action == "BLOCKED"
                        else (
                            "guardrail.mask"
                            if action == "GUARDRAIL_INTERVENED"
                            else "guardrail.scan"
                        )
                    ),
                    profile=policy.name,
                    input_type=input_type,
                    entity_counts=dict(entity_counts),
                    latency_ms=latency_ms,
                    litellm_call_id=litellm_call_id,
                    litellm_trace_id=litellm_trace_id,
                    outcome=outcome,
                    tenant_id=tenant_id,
                )
            )
        return ScanOutcome(
            action=action,
            texts=texts,
            blocked_reason=blocked_reason,
            entity_counts=entity_counts,
            deciding_detector=deciding_detector,
        )
