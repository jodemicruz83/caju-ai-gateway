"""Additional Brazilian entity recognizers (RG, address)."""

from __future__ import annotations

import re
from typing import Optional

from presidio_analyzer import Pattern, PatternRecognizer


class BrRgRecognizer(PatternRecognizer):
    PATTERNS = [
        Pattern("BR RG formatted", r"\b\d{1,2}\.\d{3}\.\d{3}-[\dXx]\b", 0.55),
        Pattern("BR RG plain", r"\b\d{7,9}\b", 0.25),
    ]

    CONTEXT = ["rg", "identidade", "registro geral"]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="BR_RG",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="pt",
            name="BrRgRecognizer",
        )

    def validate_result(self, pattern_text: str) -> Optional[bool]:
        if re.search(r"[.\-]", pattern_text):
            return True
        return None


class BrCepRecognizer(PatternRecognizer):
    """Brazilian postal code (CEP)."""

    PATTERNS = [
        Pattern("BR CEP formatted", r"(?<!\d)\d{5}-\d{3}(?!\d)", 0.65),
        Pattern("BR CEP plain", r"(?<!\d)\d{8}(?!\d)", 0.4),
    ]

    CONTEXT = ["cep", "postal", "endereço", "endereco", "código postal"]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="BR_CEP",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="pt",
            name="BrCepRecognizer",
        )

    def validate_result(self, pattern_text: str) -> Optional[bool]:
        digits = re.sub(r"\D", "", pattern_text)
        if len(digits) != 8:
            return False
        return True


class PixRandomKeyRecognizer(PatternRecognizer):
    """Random PIX key (UUID layout)."""

    PATTERNS = [
        Pattern(
            "PIX random UUID",
            r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
            0.7,
        ),
    ]

    CONTEXT = ["pix", "chave pix", "chave aleatória", "chave aleatoria"]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="PIX_RANDOM_KEY",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="pt",
            name="PixRandomKeyRecognizer",
        )


class BrPlateRecognizer(PatternRecognizer):
    """Brazilian vehicle plates (legacy ABC-1234 and Mercosul ABC1D23)."""

    PATTERNS = [
        Pattern("BR plate Mercosul", r"\b[A-Z]{3}\d[A-Z0-9]\d{2}\b", 0.65),
        Pattern("BR plate legacy", r"\b[A-Z]{3}-?\d{4}\b", 0.55),
    ]

    CONTEXT = ["placa", "veículo", "veiculo", "automóvel", "automovel", "carro"]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="BR_PLATE",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="pt",
            name="BrPlateRecognizer",
        )


class BrAddressRecognizer(PatternRecognizer):
    PATTERNS = [
        Pattern(
            "BR street address",
            r"\b(?:Rua|Av\.?|Avenida|Travessa|Alameda|Praça|Rodovia)\s+[\wÀ-ú][\wÀ-ú\s]{2,40},?\s*n[ºo°]?\s*\d{1,5}\b",
            0.55,
        ),
    ]

    CONTEXT = ["endereço", "endereco", "morada", "residência", "residencia"]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="BR_ADDRESS",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="pt",
            name="BrAddressRecognizer",
        )