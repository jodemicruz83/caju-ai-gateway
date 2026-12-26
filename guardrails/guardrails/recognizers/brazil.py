"""Brazilian identifier recognizers with checksum validation."""

from __future__ import annotations

from typing import Optional

from presidio_analyzer import Pattern, PatternRecognizer

from guardrails.validation import is_valid_br_phone, is_valid_cnpj, is_valid_cpf


class BrCpfRecognizer(PatternRecognizer):
    """Brazilian CPF with regex + modulo-11 check."""

    COUNTRY_CODE = "br"

    PATTERNS = [
        Pattern("BR CPF formatted", r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b", 0.6),
        Pattern("BR CPF plain", r"\b\d{11}\b", 0.4),
    ]

    CONTEXT = ["cpf", "cadastro", "pessoa", "titular", "documento"]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="BR_CPF",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="pt",
            name="BrCpfRecognizer",
        )

    def validate_result(self, pattern_text: str) -> Optional[bool]:
        return is_valid_cpf(pattern_text)


class BrCnpjRecognizer(PatternRecognizer):
    """Brazilian CNPJ with regex + checksum."""

    COUNTRY_CODE = "br"

    PATTERNS = [
        Pattern("BR CNPJ formatted", r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b", 0.6),
        Pattern("BR CNPJ plain", r"\b\d{14}\b", 0.4),
    ]

    CONTEXT = ["cnpj", "empresa", "razão", "razao", "sociedade", "matriz"]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="BR_CNPJ",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="pt",
            name="BrCnpjRecognizer",
        )

    def validate_result(self, pattern_text: str) -> Optional[bool]:
        return is_valid_cnpj(pattern_text)


class BrPhoneRecognizer(PatternRecognizer):
    """Mobile and landline numbers common in Brazil."""

    COUNTRY_CODE = "br"

    PATTERNS = [
        Pattern(
            "BR phone intl",
            r"(?:\+55\s?)?(?:\(?\d{2}\)?\s?)?(?:9\d{4}[-\s]?\d{4}|\d{4}[-\s]?\d{4})\b",
            0.5,
        ),
        Pattern("BR mobile plain", r"\b(?:55)?\d{2}9\d{8}\b", 0.35),
    ]

    CONTEXT = ["telefone", "celular", "whatsapp", "contato", "fone"]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="BR_PHONE",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="pt",
            name="BrPhoneRecognizer",
        )

    def validate_result(self, pattern_text: str) -> Optional[bool]:
        return is_valid_br_phone(pattern_text)