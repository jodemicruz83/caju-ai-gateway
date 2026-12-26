"""Microsoft Presidio connector (in-process or HTTP)."""

from __future__ import annotations

import os
import time
from typing import Any, Dict, List, Optional

import httpx
from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig
from presidio_anonymizer.entities import RecognizerResult as AnonRecognizerResult

from guardrails.agents.base import AgentContext, AgentPermission, AgentResult
from guardrails.models_setup import nlp_models
from guardrails.connectors.base import BaseConnector, ConnectorConfig, ConnectorHealth
from guardrails.features import feature_store
from guardrails.policy import EntityAction, default_rule_for_entity, load_policy, resolve_profile_path
from guardrails.recognizers import BrCnpjRecognizer, BrCpfRecognizer, BrPhoneRecognizer


def _build_local_analyzer() -> AnalyzerEngine:
    registry = RecognizerRegistry()
    registry.load_predefined_recognizers(languages=["pt", "en"], countries=[])
    registry.supported_languages = ["pt", "en"]
    registry.add_recognizer(BrCpfRecognizer())
    registry.add_recognizer(BrCnpjRecognizer())
    registry.add_recognizer(BrPhoneRecognizer())
    nlp_config = {
        "nlp_engine_name": "spacy",
        "models": nlp_models(),
    }
    nlp_engine = NlpEngineProvider(nlp_configuration=nlp_config).create_engine()
    return AnalyzerEngine(
        registry=registry, nlp_engine=nlp_engine, supported_languages=["en", "pt"]
    )


class PresidioConnector(BaseConnector):
    connector_type = "presidio"

    def __init__(self, config: ConnectorConfig) -> None:
        if not config.permissions:
            config.permissions = ["mutate_text", "enforce_block"]
        if not config.description:
            config.description = (
                "Microsoft Presidio PII analyzer + anonymizer. Use for personal data "
                "(CPF, email, phone, IBAN…). Not for behavioral anomaly detection."
            )
        super().__init__(config)
        self._analyzer: Optional[AnalyzerEngine] = None
        self._anonymizer: Optional[AnonymizerEngine] = None
        self.analyzer_url = (
            config.options.get("analyzer_url")
            or os.environ.get("PRESIDIO_ANALYZER_URL")
            or ""
        ).rstrip("/")
        self.anonymizer_url = (
            config.options.get("anonymizer_url")
            or os.environ.get("PRESIDIO_ANONYMIZER_URL")
            or ""
        ).rstrip("/")
        # Prefer HTTP when analyzer URL is provided (Docker split).
        env_mode = os.environ.get("PRESIDIO_CONNECTOR_MODE", "").strip()
        if env_mode in ("http", "in_process"):
            self.mode = env_mode  # type: ignore[assignment]
        elif self.analyzer_url:
            self.mode = "http"
        else:
            self.mode = config.mode
        self.score_threshold = float(config.options.get("score_threshold", 0.4))
        self.default_language = str(config.options.get("default_language", "pt"))
        if self.mode == "in_process":
            self._analyzer = _build_local_analyzer()
            self._anonymizer = AnonymizerEngine()

    def health(self) -> ConnectorHealth:
        if self.mode == "http":
            if not self.analyzer_url:
                return ConnectorHealth(self.id, "down", "PRESIDIO_ANALYZER_URL missing")
            try:
                r = httpx.get(f"{self.analyzer_url}/health", timeout=3.0)
                if r.status_code >= 400:
                    return ConnectorHealth(self.id, "degraded", f"analyzer HTTP {r.status_code}")
                return ConnectorHealth(self.id, "ok", "http analyzer reachable")
            except Exception as exc:  # noqa: BLE001
                return ConnectorHealth(self.id, "down", str(exc))
        return ConnectorHealth(self.id, "ok", "in_process analyzer ready")

    def _analyze_local(self, text: str, language: str) -> List[Dict[str, Any]]:
        assert self._analyzer is not None
        results = self._analyzer.analyze(
            text=text,
            language=language,
            score_threshold=self.score_threshold,
        )
        return [
            {
                "entity_type": r.entity_type,
                "start": r.start,
                "end": r.end,
                "score": r.score,
            }
            for r in results
        ]

    def _analyze_http(self, text: str, language: str) -> List[Dict[str, Any]]:
        payload = {
            "text": text,
            "language": language,
            "score_threshold": self.score_threshold,
        }
        with httpx.Client(timeout=30.0) as client:
            resp = client.post(f"{self.analyzer_url}/analyze", json=payload)
            resp.raise_for_status()
            data = resp.json()
            if isinstance(data, dict):
                data = [data]
            return [
                {
                    "entity_type": item.get("entity_type"),
                    "start": item.get("start"),
                    "end": item.get("end"),
                    "score": item.get("score", 0),
                }
                for item in data
            ]

    def _anonymize(
        self, text: str, hits: List[Dict[str, Any]], operators: Dict[str, OperatorConfig]
    ) -> str:
        if not hits or not operators:
            return text
        anon_results = [
            AnonRecognizerResult(
                entity_type=h["entity_type"],
                start=int(h["start"]),
                end=int(h["end"]),
                score=float(h.get("score") or 0),
            )
            for h in hits
            if h.get("entity_type") in operators
        ]
        if not anon_results:
            return text
        if self.mode == "http" and self.anonymizer_url:
            body = {
                "text": text,
                "analyzer_results": [
                    {
                        "entity_type": r.entity_type,
                        "start": r.start,
                        "end": r.end,
                        "score": r.score,
                    }
                    for r in anon_results
                ],
                "anonymizers": {
                    et: {"type": op.operator_name, **(op.params or {})}
                    for et, op in operators.items()
                },
            }
            with httpx.Client(timeout=30.0) as client:
                resp = client.post(f"{self.anonymizer_url}/anonymize", json=body)
                resp.raise_for_status()
                return str(resp.json().get("text", text))
        assert self._anonymizer is not None
        return self._anonymizer.anonymize(
            text=text, analyzer_results=anon_results, operators=operators
        ).text

    def _operators_for(self, profile: str, entity_types: List[str]) -> Dict[str, OperatorConfig]:
        policy = load_policy(resolve_profile_path(profile))
        operators: Dict[str, OperatorConfig] = {}
        for entity in entity_types:
            rule = policy.entities.get(entity, default_rule_for_entity(entity))
            if rule.action == EntityAction.ALLOW:
                continue
            if rule.action == EntityAction.BLOCK:
                operators[entity] = OperatorConfig("redact")
            else:
                operators[entity] = OperatorConfig("replace", {"new_value": f"<{entity}>"})
        return operators

    def run(self, ctx: AgentContext, focus: str | None = None) -> AgentResult:
        started = time.perf_counter()
        tid = ctx.tenant_id
        if not feature_store.is_enabled("pii_detection", tid):
            return AgentResult(
                agent_id=self.id,
                action="NONE",
                texts=ctx.texts,
                evidence={"skipped": "pii_detection_disabled", "connector": "presidio"},
                latency_ms=(time.perf_counter() - started) * 1000,
            )

        policy = load_policy(resolve_profile_path(ctx.profile))
        language = policy.language or self.default_language
        processed: List[str] = []
        entity_counts: Dict[str, int] = {}
        blocked_reason: Optional[str] = None
        intervened = False
        masking_on = feature_store.is_enabled("pii_masking", tid)

        for text in ctx.texts:
            hits = (
                self._analyze_http(text, language)
                if self.mode == "http"
                else self._analyze_local(text, language)
            )
            # Apply policy thresholds / allow
            filtered = []
            for h in hits:
                et = str(h.get("entity_type") or "")
                rule = policy.entities.get(et, default_rule_for_entity(et))
                if float(h.get("score") or 0) < rule.threshold:
                    continue
                if rule.action == EntityAction.ALLOW:
                    continue
                if not feature_store.is_enabled("brazilian_recognizers", tid) and et.startswith(
                    "BR_"
                ):
                    continue
                filtered.append(h)
                entity_counts[et] = entity_counts.get(et, 0) + 1
                if rule.action == EntityAction.BLOCK and blocked_reason is None:
                    blocked_reason = f"entity_blocked:{et}"

            if blocked_reason:
                processed.append(text)
                continue
            if not filtered or not masking_on:
                processed.append(text)
                continue

            operators = self._operators_for(
                ctx.profile, sorted({str(h["entity_type"]) for h in filtered})
            )
            new_text = self._anonymize(text, filtered, operators)
            if new_text != text:
                intervened = True
            processed.append(new_text)

        latency = (time.perf_counter() - started) * 1000
        if blocked_reason:
            return AgentResult(
                agent_id=self.id,
                action="BLOCKED",
                texts=ctx.texts,
                blocked_reason=blocked_reason,
                evidence={
                    "entity_counts": entity_counts,
                    "mode": self.mode,
                    "focus": focus,
                    "connector": "presidio",
                },
                latency_ms=latency,
            )
        return AgentResult(
            agent_id=self.id,
            action="GUARDRAIL_INTERVENED" if intervened else "NONE",
            texts=processed,
            evidence={
                "entity_counts": entity_counts,
                "mode": self.mode,
                "focus": focus,
                "connector": "presidio",
            },
            latency_ms=latency,
        )