"""Presidio PII analysis + masking (runs after url_safety)."""

from __future__ import annotations

import os
from collections import Counter
from typing import Dict, List, Tuple

from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig
from presidio_anonymizer.entities import RecognizerResult as AnonRecognizerResult

from guardrails.features import feature_store
from guardrails.models_setup import nlp_models
from guardrails.policy import EntityAction, GuardrailPolicy, default_rule_for_entity
from guardrails.recognizers import (
    BrAddressRecognizer,
    BrCepRecognizer,
    BrCnpjRecognizer,
    BrCpfRecognizer,
    BrPhoneRecognizer,
    BrPlateRecognizer,
    BrRgRecognizer,
    PixRandomKeyRecognizer,
    SensitiveDataRecognizer,
)

BR_ENTITIES = {
    "BR_CPF",
    "BR_CNPJ",
    "BR_PHONE",
    "BR_RG",
    "BR_ADDRESS",
    "BR_CEP",
    "PIX_RANDOM_KEY",
    "BR_PLATE",
}

# Entities that url_safety already handled on original text — still allow Presidio
# to see them, but URL masking must not hide credentials/IPs from url_safety.
_URL_ENTITY = "URL"


def build_analyzer() -> AnalyzerEngine:
    registry = RecognizerRegistry()
    registry.load_predefined_recognizers(languages=["pt", "en"], countries=[])
    registry.supported_languages = ["pt", "en"]
    registry.add_recognizer(BrCpfRecognizer())
    registry.add_recognizer(BrCnpjRecognizer())
    registry.add_recognizer(BrPhoneRecognizer())
    registry.add_recognizer(BrRgRecognizer())
    registry.add_recognizer(BrCepRecognizer())
    registry.add_recognizer(PixRandomKeyRecognizer())
    registry.add_recognizer(BrPlateRecognizer())
    registry.add_recognizer(BrAddressRecognizer())
    registry.add_recognizer(SensitiveDataRecognizer())

    nlp_config = {
        "nlp_engine_name": "spacy",
        "models": nlp_models(),
    }
    provider = NlpEngineProvider(nlp_configuration=nlp_config)
    nlp_engine = provider.create_engine()
    return AnalyzerEngine(
        registry=registry, nlp_engine=nlp_engine, supported_languages=["en", "pt"]
    )


class PiiEngine:
    def __init__(self) -> None:
        self._analyzer = build_analyzer()
        self._anonymizer = AnonymizerEngine()
        self._encrypt_key = os.environ.get(
            "GUARDRAILS_ENCRYPT_KEY", "local-dev-key-change-me"
        )

    def _operators_for(
        self, entities: List[str], policy: GuardrailPolicy, tenant_id: str | None = None
    ) -> Dict[str, OperatorConfig]:
        operators: Dict[str, OperatorConfig] = {}
        reversible = feature_store.is_enabled("reversible_pseudonymization", tenant_id)
        for entity in entities:
            rule = policy.entities.get(entity, default_rule_for_entity(entity))
            if rule.action == EntityAction.ALLOW:
                continue
            if rule.action == EntityAction.BLOCK:
                operators[entity] = OperatorConfig("redact")
            elif rule.action == EntityAction.PSEUDONYMIZE and reversible:
                operators[entity] = OperatorConfig("encrypt", {"key": self._encrypt_key})
            else:
                operators[entity] = OperatorConfig(
                    "replace", {"new_value": f"<{entity}>"}
                )
        return operators

    def scan(
        self,
        texts: List[str],
        *,
        policy: GuardrailPolicy,
        only: "set[str] | None" = None,
        respect_flags: bool = True,
        tenant_id: str | None = None,
    ) -> Tuple[List[str], dict[str, int], str | None, bool]:
        """Returns (texts, entity_counts, blocked_reason, intervened).

        ``only`` restricts detection to those entity types and ``respect_flags=False``
        ignores the global feature toggles (used by managed guardrails).
        """
        if respect_flags and not feature_store.is_enabled("pii_detection", tenant_id):
            return texts, {}, None, False

        masking_on = (
            True
            if not respect_flags
            else feature_store.is_enabled("pii_masking", tenant_id)
        )
        br_on = (
            True
            if not respect_flags
            else feature_store.is_enabled("brazilian_recognizers", tenant_id)
        )
        entity_counts: Counter[str] = Counter()
        processed: List[str] = []
        blocked_reason: str | None = None
        intervened = False

        for text in texts:
            results = self._analyzer.analyze(
                text=text,
                language=policy.language,
                entities=None,
            )
            filtered = []
            for result in results:
                if only is not None and result.entity_type not in only:
                    continue
                if result.entity_type in BR_ENTITIES and not br_on:
                    continue
                rule = policy.entities.get(
                    result.entity_type, default_rule_for_entity(result.entity_type)
                )
                if result.score < rule.threshold:
                    continue
                if rule.action == EntityAction.ALLOW:
                    continue
                # Keep URL unmasked when policy says allow (lgpd default) so
                # we never re-introduce the v5 bug of masking before url_safety.
                if result.entity_type == _URL_ENTITY and rule.action == EntityAction.ALLOW:
                    continue
                filtered.append(result)
                entity_counts[result.entity_type] += 1
                if rule.action == EntityAction.BLOCK and blocked_reason is None:
                    blocked_reason = f"entity_blocked:{result.entity_type}"

            if blocked_reason:
                processed.append(text)
                continue

            if not filtered or not masking_on:
                processed.append(text)
                continue

            entity_types = sorted({r.entity_type for r in filtered})
            operators = self._operators_for(entity_types, policy, tenant_id)
            anon_results = [
                AnonRecognizerResult(
                    entity_type=r.entity_type,
                    start=r.start,
                    end=r.end,
                    score=r.score,
                )
                for r in filtered
            ]
            if operators:
                anonymized = self._anonymizer.anonymize(
                    text=text,
                    analyzer_results=anon_results,
                    operators=operators,
                )
                if anonymized.text != text:
                    intervened = True
                processed.append(anonymized.text)
            else:
                processed.append(text)

        return processed, dict(entity_counts), blocked_reason, intervened
