"""Provider metadata and config validation for managed guardrails."""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from guardrails.managed import patterns as pat
from guardrails.managed.credentials import reject_aws_credential_keys, reject_http_secret_keys

Mode = Literal["pre_call", "post_call", "during_call", "logging_only"]
Action = Literal["BLOCK", "MASK", "ALLOW"]

MAX_PATTERNS = 100
MAX_WORDS = 5000

PII_ENTITIES: List[Dict[str, str]] = [
    {"id": "BR_CPF", "label": "CPF", "group": "brazilian"},
    {"id": "BR_CNPJ", "label": "CNPJ", "group": "brazilian"},
    {"id": "BR_RG", "label": "RG", "group": "brazilian"},
    {"id": "BR_CEP", "label": "CEP", "group": "brazilian"},
    {"id": "PIX_RANDOM_KEY", "label": "Random PIX key", "group": "brazilian"},
    {"id": "BR_PHONE", "label": "Phone (BR)", "group": "brazilian"},
    {"id": "BR_PLATE", "label": "Vehicle plate", "group": "brazilian"},
    {"id": "BR_ADDRESS", "label": "Street address", "group": "brazilian"},
    {"id": "IBAN_CODE", "label": "IBAN", "group": "european"},
    {"id": "PHONE_NUMBER", "label": "Phone (international)", "group": "european"},
    {"id": "EMAIL_ADDRESS", "label": "Email", "group": "common"},
    {"id": "PERSON", "label": "Person name", "group": "common"},
    {"id": "CREDIT_CARD", "label": "Credit card", "group": "common"},
    {"id": "IP_ADDRESS", "label": "IP address", "group": "european"},
    {"id": "MEDICAL_LICENSE", "label": "Medical record / license", "group": "european"},
    {"id": "NRP", "label": "Nationality / religion / political group", "group": "sensitive"},
    {"id": "SENSITIVE_DATA", "label": "Sensitive data (LGPD Art. 11 / GDPR Art. 9)", "group": "sensitive"},
    {"id": "URL", "label": "URL", "group": "common"},
    {"id": "LOCATION", "label": "Location", "group": "common"},
    {"id": "DATE_TIME", "label": "Date and time", "group": "common"},
    {"id": "CRYPTO", "label": "Cryptocurrency wallet", "group": "common"},
]
PII_IDS = {e["id"] for e in PII_ENTITIES}

PROVIDERS: List[Dict[str, Any]] = [
    {
        "id": "caju_content_filter",
        "label": "Caju Content Filter",
        "description": "Regex patterns (predefined or custom) and blocked words.",
        "steps": ["basic", "patterns", "words"],
        "default_mode": "pre_call",
        "default_config": {"patterns": [], "words": []},
    },
    {
        "id": "caju_limits",
        "label": "Caju Consumption Limits",
        "description": "Block oversized inputs and per-key request floods (HTTP 429).",
        "steps": ["basic", "limits"],
        "default_mode": "pre_call",
        "default_config": {"max_chars": 24000, "requests_per_minute": None},
    },
    {
        "id": "caju_pii",
        "label": "Caju PII Masking",
        "description": "Basic personal data detection and masking with Presidio and built-in recognizers.",
        "steps": ["basic", "entities"],
        "default_mode": "pre_call",
        "default_config": {"entities": [], "threshold": 0.5},
    },
    {
        "id": "caju_prompt_injection",
        "label": "Caju Prompt Injection",
        "description": "Prompt injection, jailbreak, and system-prompt leak requests (pt-BR and English).",
        "steps": ["basic"],
        "default_mode": "pre_call",
        "default_config": {},
    },
    {
        "id": "caju_secrets",
        "label": "Caju Secrets",
        "description": "API keys, tokens, passwords, and connection strings.",
        "steps": ["basic", "secrets"],
        "default_mode": "pre_call",
        "default_config": {"action": "MASK"},
    },
    {
        "id": "caju_output_validation",
        "label": "Caju Output Validation",
        "description": "Unsafe HTML/markdown, destructive SQL, and commands in model responses.",
        "steps": ["basic", "output"],
        "default_mode": "post_call",
        "default_config": {"html_action": "sanitize", "sql_action": "block"},
    },
    {
        "id": "nemo_guardrails",
        "label": "NVIDIA NeMo Guardrails (IORails)",
        "description": (
            "Modern NeMo IORails Checks API or OpenAI/LiteLLM gateway. "
            "LLMRails and Colang 1.x/2.x are not supported. Runs after local Caju detectors. "
            "Bearer tokens are read from a named environment variable only."
        ),
        "steps": ["basic", "nemo"],
        "default_mode": "pre_call",
        "default_config": {
            "endpoint_url": "http://nemo-guardrails:8000",
            "api_mode": "checks_api",
            "config_id": "",
            "rails": [],
            "timeout_ms": 3000,
            "fail_mode": "open",
        },
    },
    {
        "id": "guardrails_ai",
        "label": "Guardrails AI (self-hosted API)",
        "description": (
            "Self-hosted guardrails-api with local PyPI validators (guardrails-ai-*). "
            "The public Hub was retired; validators run on your side. Runs after local Caju detectors."
        ),
        "steps": ["basic", "guardrails_ai"],
        "default_mode": "pre_call",
        "default_config": {
            "endpoint_url": "http://guardrails-api:8000",
            "guard_name": "",
            "endpoint_mode": "validate",
            "validators": [],
            "on_fail": "exception",
            "timeout_ms": 3000,
            "fail_mode": "open",
        },
    },
]
PROVIDER_IDS = {p["id"] for p in PROVIDERS}

EXTERNAL_ENGINE_PROVIDERS = frozenset(
    {"nemo_guardrails", "guardrails_ai"}
)

ENGINE_FEATURE_BY_PROVIDER: Dict[str, str] = {
    "nemo_guardrails": "nemo_guardrails",
    "guardrails_ai": "guardrails_ai",
}

CAJU_FEATURE_BY_PROVIDER: Dict[str, str] = {
    "caju_pii": "pii_detection",
    "caju_prompt_injection": "prompt_injection",
    "caju_secrets": "secrets_detection",
    "caju_output_validation": "output_handling",
}

_IAM_ROLE_ARN = r"^arn:aws:iam::\d{12}:role/.+$"


class NemoGuardrailsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    caju_platform_preset: Optional[str] = Field(default=None, max_length=128)
    endpoint_url: str = Field(default="", max_length=512)
    platform_managed: bool = False
    enabled: bool = True
    api_mode: Literal["checks_api", "openai_gateway"] = "checks_api"
    config_id: str = Field(min_length=1, max_length=256)
    rails: List[str] = Field(default_factory=list)
    auth_header_env: Optional[str] = Field(default=None, max_length=128)
    timeout_ms: int = Field(default=3000, ge=200, le=15_000)
    fail_mode: Literal["open", "closed"] = "open"

    @model_validator(mode="before")
    @classmethod
    def _no_secrets(cls, data: Any) -> Any:
        reject_http_secret_keys(data)
        return data

    @model_validator(mode="after")
    def _endpoint_rules(self) -> NemoGuardrailsConfig:
        url = self.endpoint_url.strip()
        if self.platform_managed:
            if url and not url.startswith(("http://", "https://")):
                raise ValueError("endpoint_url must start with http:// or https://")
            self.endpoint_url = url
            return self
        if not url:
            raise ValueError("endpoint_url is required")
        if not url.startswith(("http://", "https://")):
            raise ValueError("endpoint_url must start with http:// or https://")
        self.endpoint_url = url
        return self

    @field_validator("config_id")
    @classmethod
    def _config_id(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("config_id is required")
        return v


class GuardrailsAiConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    caju_platform_preset: Optional[str] = Field(default=None, max_length=128)
    endpoint_url: str = Field(default="", max_length=512)
    platform_managed: bool = False
    enabled: bool = True
    guard_name: str = Field(min_length=1, max_length=256)
    endpoint_mode: Literal["validate", "openai_proxy"] = "validate"
    validators: List[str] = Field(default_factory=list)
    on_fail: Literal["exception", "fix", "filter", "refrain", "noop"] = "exception"
    auth_header_env: Optional[str] = Field(default=None, max_length=128)
    timeout_ms: int = Field(default=3000, ge=200, le=15_000)
    fail_mode: Literal["open", "closed"] = "open"

    @model_validator(mode="before")
    @classmethod
    def _no_secrets(cls, data: Any) -> Any:
        reject_http_secret_keys(data)
        return data

    @model_validator(mode="after")
    def _endpoint_rules(self) -> GuardrailsAiConfig:
        url = self.endpoint_url.strip()
        if self.platform_managed:
            if url and not url.startswith(("http://", "https://")):
                raise ValueError("endpoint_url must start with http:// or https://")
            self.endpoint_url = url
            return self
        if not url:
            raise ValueError("endpoint_url is required")
        if not url.startswith(("http://", "https://")):
            raise ValueError("endpoint_url must start with http:// or https://")
        self.endpoint_url = url
        return self

    @field_validator("guard_name")
    @classmethod
    def _guard_name(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("guard_name is required")
        return v


class PatternEntry(BaseModel):
    model_config = ConfigDict(extra="ignore")
    kind: Literal["predefined", "custom"]
    pattern_id: Optional[str] = None
    name: str = Field(min_length=1, max_length=80)
    regex: Optional[str] = None
    action: Action = "BLOCK"

    @model_validator(mode="after")
    def _check(self) -> "PatternEntry":
        if self.kind == "predefined":
            spec = pat.BY_ID.get(self.pattern_id or "")
            if spec is None:
                raise ValueError(f"unknown predefined pattern: {self.pattern_id}")
            self.regex = spec.regex
        else:
            err = pat.validate_custom_regex(self.regex or "")
            if err:
                raise ValueError(f"regex '{self.name}': {err}")
            self.pattern_id = None
        return self


class WordEntry(BaseModel):
    model_config = ConfigDict(extra="ignore")
    word: str = Field(min_length=1, max_length=200)
    action: Action = "BLOCK"
    description: Optional[str] = Field(default=None, max_length=300)

    @field_validator("word")
    @classmethod
    def _strip(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("empty word")
        return v


class ContentFilterConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")
    patterns: List[PatternEntry] = Field(default_factory=list, max_length=MAX_PATTERNS)
    words: List[WordEntry] = Field(default_factory=list, max_length=MAX_WORDS)


class PiiEntityEntry(BaseModel):
    model_config = ConfigDict(extra="ignore")
    entity: str
    action: Action = "MASK"

    @field_validator("entity")
    @classmethod
    def _known(cls, v: str) -> str:
        if v not in PII_IDS:
            raise ValueError(f"unknown PII entity: {v}")
        return v


RegimeChoice = Literal["tenant", "lgpd", "gdpr", "both"]


class PiiConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")
    entities: List[PiiEntityEntry] = Field(default_factory=list)
    threshold: float = Field(default=0.5, ge=0.1, le=1.0)
    data_regime: RegimeChoice = "tenant"
    legal_basis_lgpd_art7: Optional[str] = Field(default=None, max_length=2000)
    legal_basis_lgpd_art11: Optional[str] = Field(default=None, max_length=2000)
    legal_basis_gdpr_art6: Optional[str] = Field(default=None, max_length=2000)
    legal_basis_gdpr_art9: Optional[str] = Field(default=None, max_length=2000)


class LimitsConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")
    max_chars: Optional[int] = Field(default=None, ge=1, le=10_000_000)
    requests_per_minute: Optional[int] = Field(default=None, ge=1, le=1_000_000)

    @model_validator(mode="after")
    def _one(self) -> "LimitsConfig":
        if self.max_chars is None and self.requests_per_minute is None:
            raise ValueError("set at least one limit: max size or requests per minute")
        return self


class EmptyConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")


class SecretsConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")
    action: Action = "MASK"


class OutputConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")
    html_action: Literal["sanitize", "block"] = "sanitize"
    sql_action: Literal["block", "allow"] = "block"


CONFIG_MODELS = {
    "caju_content_filter": ContentFilterConfig,
    "caju_pii": PiiConfig,
    "caju_prompt_injection": EmptyConfig,
    "caju_secrets": SecretsConfig,
    "caju_output_validation": OutputConfig,
    "caju_limits": LimitsConfig,
    "nemo_guardrails": NemoGuardrailsConfig,
    "guardrails_ai": GuardrailsAiConfig,
}


def is_local_managed_provider(provider: str) -> bool:
    return provider.startswith("caju_")


def is_external_engine_provider(provider: str) -> bool:
    return provider in EXTERNAL_ENGINE_PROVIDERS



def engine_feature_for_provider(provider: str) -> Optional[str]:
    return ENGINE_FEATURE_BY_PROVIDER.get(provider)


def caju_feature_for_provider(provider: str) -> Optional[str]:
    return CAJU_FEATURE_BY_PROVIDER.get(provider)


class GuardrailIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    name: str = Field(min_length=1, max_length=100)
    provider: str
    mode: Mode
    always_on: bool = False
    config: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("empty name")
        return v

    @field_validator("provider")
    @classmethod
    def _provider(cls, v: str) -> str:
        if v not in PROVIDER_IDS:
            raise ValueError(f"unknown provider: {v}")
        return v

    @model_validator(mode="after")
    def _config(self) -> "GuardrailIn":
        self.config = CONFIG_MODELS[self.provider].model_validate(self.config).model_dump()
        return self
