"""Runtime feature flags (editable from the Caju AI dashboard)."""

from __future__ import annotations

import json
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class FeatureFlag:
    id: str
    name: str
    description: str
    enabled: bool
    category: str


@dataclass
class ProductSettings:
    active_profile: str = "lgpd"
    features: Dict[str, FeatureFlag] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "active_profile": self.active_profile,
            "features": {k: asdict(v) for k, v in self.features.items()},
        }


DEFAULT_FEATURES: List[FeatureFlag] = [
    FeatureFlag(
        id="pii_detection",
        name="PII detection",
        description="Scans prompts and responses with Presidio and custom recognizers.",
        enabled=True,
        category="protection",
    ),
    FeatureFlag(
        id="pii_masking",
        name="PII masking",
        description="Replaces detected entities with placeholders (e.g. <BR_CPF>).",
        enabled=True,
        category="protection",
    ),
    FeatureFlag(
        id="prompt_injection",
        name="Anti prompt-injection",
        description="Injection, indirect RAG, role-hijack, and system-prompt leak (pt-BR + EN).",
        enabled=True,
        category="security",
    ),
    FeatureFlag(
        id="brazilian_recognizers",
        name="BR recognizers (CPF/CNPJ/phone)",
        description="LGPD validators with checksums and Brazilian area codes.",
        enabled=True,
        category="lgpd",
    ),
    FeatureFlag(
        id="pre_call_enforcement",
        name="Pre-call enforcement",
        description="Applies policies on input (input_type=request).",
        enabled=True,
        category="pipeline",
    ),
    FeatureFlag(
        id="post_call_enforcement",
        name="Post-call enforcement",
        description="Applies policies on model output (input_type=response).",
        enabled=True,
        category="pipeline",
    ),
    FeatureFlag(
        id="audit_logging",
        name="PII-free audit",
        description="Emits JSON events with counts and latency (no raw text).",
        enabled=True,
        category="observability",
    ),
    FeatureFlag(
        id="reversible_pseudonymization",
        name="Reversible pseudonymization",
        description="Uses Presidio encrypt operator when policy requests it.",
        enabled=False,
        category="protection",
    ),
    FeatureFlag(
        id="anomaly_detection",
        name="Anomaly detection",
        description="Behavioral only: size, burst, and control-character density.",
        enabled=True,
        category="security",
    ),
    FeatureFlag(
        id="secrets_detection",
        name="Secrets and tokens",
        description="detect-secrets plus custom rules; masks by default.",
        enabled=True,
        category="owasp",
    ),
    FeatureFlag(
        id="output_handling",
        name="Unsafe output",
        description="HTML/markdown (nh3), dangerous commands, SQL (sqlglot), jsonschema.",
        enabled=True,
        category="owasp",
    ),
    FeatureFlag(
        id="url_safety",
        name="Risky URLs",
        description="Credentials in URL, literal IP, executables, shorteners, javascript:/data:.",
        enabled=True,
        category="owasp",
    ),
    FeatureFlag(
        id="excessive_agency",
        name="Excessive agency",
        description="Blocks shell, payment, or bulk-email requests.",
        enabled=True,
        category="owasp",
    ),
    FeatureFlag(
        id="nemo_guardrails",
        name="NVIDIA NeMo Guardrails",
        description=(
            "When configured, calls a self-hosted NeMo IORails Checks API or gateway for "
            "nemo_guardrails managed configs (after local Caju detectors)."
        ),
        enabled=True,
        category="integrations",
    ),
    FeatureFlag(
        id="guardrails_ai",
        name="Guardrails AI",
        description=(
            "When configured, calls a self-hosted guardrails-api for guardrails_ai managed "
            "configs (after local Caju detectors)."
        ),
        enabled=True,
        category="integrations",
    ),
]


class FeatureStore:
    def __init__(self, path: Path | None = None) -> None:
        base = Path(__file__).resolve().parent.parent / "config"
        self.path = path or base / "features.json"
        self._lock = threading.RLock()
        self._settings = self._load_or_default()

    def _load_or_default(self) -> ProductSettings:
        if self.path.exists():
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            features: Dict[str, FeatureFlag] = {}
            for item in raw.get("features", []):
                features[item["id"]] = FeatureFlag(**item)
            for feat in DEFAULT_FEATURES:
                features.setdefault(feat.id, feat)
            # Drop removed FinOps / SLM flags if still present on disk
            removed = {
                "usage_metering",
                "finops_budgets",
                "model_allowlist",
                "audit_usage_trail",
                "subagents_orchestration",
                "slm_router",
                "invisible_text",
                "prompt_leakage",
                "rag_injection",
                "token_budget",
            }
            for rid in removed:
                features.pop(rid, None)
            return ProductSettings(
                active_profile=str(raw.get("active_profile", "lgpd")),
                features=features,
            )
        settings = ProductSettings(
            active_profile="lgpd",
            features={f.id: f for f in DEFAULT_FEATURES},
        )
        self._persist(settings)
        return settings

    def _persist(self, settings: ProductSettings) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "active_profile": settings.active_profile,
            "features": [asdict(f) for f in settings.features.values()],
            "product": "Caju AI — Guardrails v6",
        }
        self.path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    def get(self) -> ProductSettings:
        with self._lock:
            return self._settings

    def global_enabled(self, feature_id: str) -> bool:
        with self._lock:
            feat = self._settings.features.get(feature_id)
            return bool(feat and feat.enabled)

    def is_enabled(self, feature_id: str, tenant_id: str | None = None) -> bool:
        if tenant_id:
            from guardrails.tenancy.store import tenancy_store

            override = tenancy_store.get_feature_override(tenant_id, feature_id)
            if override is not None:
                return override
        return self.global_enabled(feature_id)

    def effective_features(self, tenant_id: str | None = None) -> List[Dict[str, Any]]:
        """Feature list with effective enabled, global default, and overridden flag."""
        overrides: Dict[str, bool] = {}
        if tenant_id:
            from guardrails.tenancy.store import tenancy_store

            overrides = tenancy_store.list_feature_overrides(tenant_id)
        out: List[Dict[str, Any]] = []
        with self._lock:
            for feat in self._settings.features.values():
                default = feat.enabled
                overridden = feat.id in overrides
                effective = overrides[feat.id] if overridden else default
                row = asdict(feat)
                row["enabled"] = effective
                row["default_enabled"] = default
                row["overridden"] = overridden
                out.append(row)
        out.sort(key=lambda r: r["id"])
        return out

    def set_feature(self, feature_id: str, enabled: bool) -> FeatureFlag:
        with self._lock:
            if feature_id not in self._settings.features:
                raise KeyError(feature_id)
            current = self._settings.features[feature_id]
            updated = FeatureFlag(
                id=current.id,
                name=current.name,
                description=current.description,
                enabled=enabled,
                category=current.category,
            )
            self._settings.features[feature_id] = updated
            self._persist(self._settings)
            return updated

    def set_profile(self, profile: str) -> ProductSettings:
        with self._lock:
            self._settings.active_profile = profile
            self._persist(self._settings)
            return self._settings

    def set_tenant_override(
        self, tenant_id: str, feature_id: str, *, enabled: Optional[bool]
    ) -> Dict[str, Any]:
        """Set tenant override (enabled bool) or clear it (enabled is None)."""
        from guardrails.tenancy.store import tenancy_store

        with self._lock:
            if feature_id not in self._settings.features:
                raise KeyError(feature_id)
        if enabled is None:
            tenancy_store.clear_feature_override(tenant_id, feature_id)
        else:
            tenancy_store.set_feature_override(tenant_id, feature_id, enabled)
        rows = self.effective_features(tenant_id)
        match = next(r for r in rows if r["id"] == feature_id)
        return match


feature_store = FeatureStore()
