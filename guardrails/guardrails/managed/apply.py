"""Apply saved guardrail configs to texts (runs before the baseline pipeline)."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from guardrails.managed import patterns as pat
from guardrails.pipeline.normalize import normalize_texts
from guardrails.pipeline.output import scan_output
from guardrails.pipeline.pii import PiiEngine
from guardrails.pipeline.prompt_injection import scan_prompt_injection
from guardrails.pipeline.secrets import scan_secrets
from guardrails.features import feature_store
from guardrails.managed.guardrails_ai import apply_guardrails_ai
from guardrails.managed.nemo_guardrails import apply_nemo_guardrails
from guardrails.managed.schemas import (
    caju_feature_for_provider,
    engine_feature_for_provider,
    is_external_engine_provider,
)
from guardrails.policy import EntityAction, EntityRule, GuardrailPolicy


class _SkipProvider(Exception):
    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass
class GuardrailRun:
    id: str
    name: str
    provider: str
    mode: str
    applied: bool
    enforced: bool = True
    skipped_reason: Optional[str] = None
    action: str = "NONE"  # NONE | BLOCKED | GUARDRAIL_INTERVENED
    rule: Optional[str] = None
    entity_counts: Dict[str, int] = field(default_factory=dict)

    def public(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "provider": self.provider,
            "mode": self.mode,
            "applied": self.applied,
            "enforced": self.enforced,
            "skipped_reason": self.skipped_reason,
            "action": self.action,
            "rule": self.rule,
            "entity_counts": self.entity_counts,
        }


@dataclass
class ManagedOutcome:
    action: str
    texts: List[str]
    blocked_reason: Optional[str] = None
    entity_counts: Dict[str, int] = field(default_factory=dict)
    entity_actions: Dict[str, str] = field(default_factory=dict)
    data_regime: Optional[str] = None
    runs: List[GuardrailRun] = field(default_factory=list)
    deciding: Optional[GuardrailRun] = None
    latency_ms: float = 0.0

    def hits(self) -> List[Dict[str, Any]]:
        """Metadata-only record of the guardrails that acted (never any text)."""
        return [
            {
                "id": r.id,
                "name": r.name,
                "mode": r.mode,
                "action": r.action,
                "rule": r.rule,
                "enforced": r.enforced,
            }
            for r in self.runs
            if r.applied and r.action != "NONE"
        ]


@dataclass
class _Step:
    texts: List[str]
    block_rule: Optional[str] = None
    counts: Dict[str, int] = field(default_factory=dict)
    entity_actions: Dict[str, str] = field(default_factory=dict)
    intervened: bool = False
    data_regime: Optional[str] = None
    rule: Optional[str] = None


def _placeholder(name: str) -> str:
    return "<" + (re.sub(r"[^A-Za-z0-9]+", "_", name).strip("_").upper() or "PADRAO") + ">"


def _spans_for_pattern(text: str, entry: Dict[str, Any]) -> List[Tuple[int, int]]:
    regex = entry.get("regex") or ""
    spec = pat.BY_ID.get(entry.get("pattern_id") or "")
    flags = spec.flags if spec else 0
    try:
        rx = pat.compile_regex(regex, flags)
    except re.error:
        return []
    validator = pat.VALIDATORS.get(spec.validator) if spec and spec.validator else None
    spans: List[Tuple[int, int]] = []
    for m in rx.finditer(text):
        if validator and not validator(m.group(0)):
            continue
        spans.append((m.start(), m.end()))
    return spans


def _word_spans(text: str, word: str) -> List[Tuple[int, int]]:
    rx = pat.compile_regex(r"(?<!\w)" + re.escape(word) + r"(?!\w)", re.IGNORECASE)
    return [(m.start(), m.end()) for m in rx.finditer(text)]


def _content_filter(cfg: Dict[str, Any], texts: List[str]) -> _Step:
    out: List[str] = []
    counts: Dict[str, int] = {}
    intervened = False
    for text in texts:
        masks: List[Tuple[int, int, str]] = []
        for entry in cfg.get("patterns", []):
            spans = _spans_for_pattern(text, entry)
            if not spans:
                continue
            label = entry.get("pattern_id") or entry["name"]
            if entry["action"] == "BLOCK":
                return _Step(texts, block_rule=f"pattern:{label}")
            ph = _placeholder(label)
            masks.extend((s, e, ph) for s, e in spans)
            counts[label] = counts.get(label, 0) + len(spans)
        for entry in cfg.get("words", []):
            spans = _word_spans(text, entry["word"])
            if not spans:
                continue
            if entry["action"] == "BLOCK":
                return _Step(texts, block_rule=f"word:{entry['word']}")
            masks.extend((s, e, "<PALAVRA_BLOQUEADA>") for s, e in spans)
            counts["WORD"] = counts.get("WORD", 0) + len(spans)
        if not masks:
            out.append(text)
            continue
        intervened = True
        masks.sort(key=lambda m: (m[0], -(m[1] - m[0])))
        merged: List[Tuple[int, int, str]] = []
        for s, e, ph in masks:
            if merged and s < merged[-1][1]:
                continue
            merged.append((s, e, ph))
        for s, e, ph in reversed(merged):
            text = text[:s] + ph + text[e:]
        out.append(text)
    return _Step(out, counts=counts, intervened=intervened)


def _action_map(action: str) -> EntityAction:
    upper = action.upper()
    if upper == "BLOCK":
        return EntityAction.BLOCK
    if upper == "ALLOW":
        return EntityAction.ALLOW
    return EntityAction.MASK


# Basic PII set used when a PII guardrail does not list entities explicitly.
BASIC_PII_ENTITIES = (
    "BR_CPF",
    "BR_CNPJ",
    "BR_RG",
    "BR_CEP",
    "PIX_RANDOM_KEY",
    "BR_PHONE",
    "BR_PLATE",
    "BR_ADDRESS",
    "PHONE_NUMBER",
    "EMAIL_ADDRESS",
    "PERSON",
    "CREDIT_CARD",
    "IP_ADDRESS",
    "SENSITIVE_DATA",
)


def _default_entities() -> List[Dict[str, Any]]:
    return [
        {"entity": eid, "action": "BLOCK" if eid == "CREDIT_CARD" else "MASK"}
        for eid in BASIC_PII_ENTITIES
    ]


def _pii(cfg: Dict[str, Any], texts: List[str], pii: PiiEngine, tenant_id: Optional[str]) -> _Step:
    configured = cfg.get("entities", [])
    entities_raw = _default_entities() if not configured else [e for e in configured if e.get("entity")]
    threshold = float(cfg.get("threshold", 0.5))
    rules = {
        str(e["entity"]): EntityRule(action=_action_map(str(e["action"])), threshold=threshold)
        for e in entities_raw
    }
    if not rules:
        return _Step(texts)
    lang = "pt"
    policy = GuardrailPolicy(name="managed", language=lang, entities=rules)
    out, counts, block, intervened = pii.scan(
        texts, policy=policy, only=set(rules), respect_flags=False
    )
    actions = {
        ent: (
            "block"
            if rules[ent].action == EntityAction.BLOCK
            else "allow"
            if rules[ent].action == EntityAction.ALLOW
            else "mask"
        )
        for ent in counts
    }
    if block:
        return _Step(
            texts,
            block_rule=block.replace("entity_blocked:", "entity:"),
            counts=counts,
            entity_actions=actions,
        )
    return _Step(out, counts=counts, entity_actions=actions, intervened=intervened)


def _run_provider(
    g: Dict[str, Any],
    texts: List[str],
    inspection: List[str],
    input_type: str,
    pii: PiiEngine,
    tenant_id: Optional[str],
) -> _Step:
    provider, cfg = g["provider"], g["config"]
    feat = engine_feature_for_provider(provider) or caju_feature_for_provider(provider)
    if feat and not feature_store.is_enabled(feat, tenant_id):
        raise _SkipProvider(f"{feat} disabled for tenant")
    if provider in {"nemo_guardrails", "guardrails_ai"} and cfg.get("enabled") is False:
        return _Step(texts)
    if provider == "caju_content_filter":
        return _content_filter(cfg, texts)
    if provider == "caju_pii":
        return _pii(cfg, texts, pii, tenant_id)
    if provider == "caju_prompt_injection":
        hits = scan_prompt_injection(inspection, input_type=input_type)
        if hits:
            return _Step(texts, block_rule=hits[0].rule)
        return _Step(texts)
    if provider == "caju_secrets":
        out, findings, counts = scan_secrets(texts, block=cfg.get("action") == "BLOCK")
        blocked = [f for f in findings if f.action == "BLOCKED"]
        if blocked:
            return _Step(texts, block_rule=f"secret:{blocked[0].rule}", counts=counts)
        return _Step(out, counts=counts, intervened=bool(findings))
    if provider == "caju_output_validation":
        if input_type != "response":
            return _Step(texts)
        out, findings, counts = scan_output(
            texts,
            block_html=cfg.get("html_action") == "block",
            block_sql=cfg.get("sql_action", "block") == "block",
        )
        blocked = [f for f in findings if f.action == "BLOCKED"]
        if blocked:
            return _Step(texts, block_rule=f"{blocked[0].detector}:{blocked[0].rule}", counts=counts)
        return _Step(out, counts=counts, intervened=any(f.action == "GUARDRAIL_INTERVENED" for f in findings))
    if provider == "nemo_guardrails":
        out, block_rule, counts, intervened, _lat, detail = apply_nemo_guardrails(
            cfg,
            texts,
            mode=str(g.get("mode") or "pre_call"),
            input_type=input_type,
        )
        if block_rule:
            return _Step(texts, block_rule=block_rule, counts=counts, rule=detail or block_rule)
        return _Step(out, counts=counts, intervened=intervened, rule=detail or None)
    if provider == "guardrails_ai":
        out, block_rule, counts, intervened, _lat, detail = apply_guardrails_ai(
            cfg,
            texts,
            mode=str(g.get("mode") or "pre_call"),
            input_type=input_type,
        )
        if block_rule:
            return _Step(texts, block_rule=block_rule, counts=counts, rule=detail or block_rule)
        return _Step(out, counts=counts, intervened=intervened, rule=detail or None)
    return _Step(texts)


def partition_guardrails(
    guardrails: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Split local Caju guardrails from external engines (order preserved within each list)."""
    local: List[Dict[str, Any]] = []
    external: List[Dict[str, Any]] = []
    for g in guardrails:
        if is_external_engine_provider(g["provider"]):
            external.append(g)
        else:
            local.append(g)
    return local, external


def merge_managed_outcomes(primary: ManagedOutcome, secondary: ManagedOutcome) -> ManagedOutcome:
    if secondary.action == "NONE" and not secondary.runs:
        return primary
    runs = list(primary.runs) + list(secondary.runs)
    counts = dict(primary.entity_counts)
    for k, v in secondary.entity_counts.items():
        counts[k] = counts.get(k, 0) + v
    actions = dict(primary.entity_actions)
    actions.update(secondary.entity_actions)
    latency = primary.latency_ms + secondary.latency_ms
    regime = secondary.data_regime or primary.data_regime

    if secondary.action == "BLOCKED":
        return ManagedOutcome(
            "BLOCKED",
            primary.texts,
            secondary.blocked_reason or primary.blocked_reason,
            counts,
            actions,
            regime,
            runs,
            secondary.deciding or primary.deciding,
            latency,
        )
    if primary.action == "BLOCKED":
        return ManagedOutcome(
            primary.action,
            primary.texts,
            primary.blocked_reason,
            counts,
            actions,
            regime,
            runs,
            primary.deciding,
            latency,
        )
    if secondary.action == "GUARDRAIL_INTERVENED":
        deciding = secondary.deciding or primary.deciding
        if secondary.deciding and secondary.deciding.enforced:
            texts = secondary.texts
        elif primary.action == "GUARDRAIL_INTERVENED" and primary.deciding and primary.deciding.enforced:
            texts = primary.texts
        else:
            texts = secondary.texts if secondary.action == "GUARDRAIL_INTERVENED" else primary.texts
        return ManagedOutcome("GUARDRAIL_INTERVENED", texts, None, counts, actions, regime, runs, deciding, latency)
    if primary.action == "GUARDRAIL_INTERVENED":
        return ManagedOutcome(
            primary.action,
            primary.texts,
            None,
            counts,
            actions,
            regime,
            runs,
            primary.deciding,
            latency,
        )
    return ManagedOutcome("NONE", primary.texts, None, counts, actions, regime, runs, None, latency)


def _applies(mode: str, input_type: str) -> Optional[str]:
    """None when the guardrail applies, else the reason it is skipped."""
    if mode == "during_call":
        return None
    if mode == "pre_call" and input_type != "request":
        return "modo pre_call só se aplica à entrada"
    if mode == "post_call" and input_type != "response":
        return "modo post_call só se aplica à saída"
    return None


def run_managed(
    guardrails: List[Dict[str, Any]],
    texts: List[str],
    input_type: str,
    pii: PiiEngine,
    tenant_id: Optional[str] = None,
) -> ManagedOutcome:
    started = time.perf_counter()
    runs: List[GuardrailRun] = []
    if not guardrails:
        return ManagedOutcome(action="NONE", texts=texts)

    _, client_texts, inspection = normalize_texts(texts)
    working = list(client_texts)
    counts: Dict[str, int] = {}
    entity_actions: Dict[str, str] = {}
    applied_regime: Optional[str] = None
    intervened = False
    deciding: Optional[GuardrailRun] = None
    blocked_reason: Optional[str] = None

    for g in guardrails:
        run = GuardrailRun(
            id=g["id"], name=g["name"], provider=g["provider"], mode=g["mode"], applied=True,
            enforced=g["mode"] != "logging_only",
        )
        skip = _applies(g["mode"], input_type)
        if skip:
            run.applied, run.skipped_reason = False, skip
            runs.append(run)
            continue
        runs.append(run)
        try:
            step = _run_provider(g, working, inspection, input_type, pii, tenant_id)
        except _SkipProvider as skip:
            run.applied = False
            run.skipped_reason = skip.reason
            continue
        if step.data_regime:
            applied_regime = step.data_regime
        if step.block_rule:
            run.action, run.rule = "BLOCKED", step.block_rule
            run.entity_counts = dict(step.counts)
            entity_actions.update(step.entity_actions)
            if run.enforced:
                blocked_reason = f"guardrail:{g['name']}:{step.block_rule}"
                deciding = run
                break
            continue
        soft_error = (
            step.counts.get("bedrock_error")
            or step.counts.get("nemo_error")
            or step.counts.get("guardrails_ai_error")
        )
        if is_external_engine_provider(g["provider"]) and soft_error and not step.intervened and not step.block_rule:
            run.action = "GUARDRAIL_INTERVENED"
            run.rule = step.rule or "engine_error:open"
            run.entity_counts = dict(step.counts)
            run.enforced = False
            runs[-1] = run
            continue
        if step.intervened:
            run.action = "GUARDRAIL_INTERVENED"
            run.rule = step.rule
            run.entity_counts = dict(step.counts)
            entity_actions.update(step.entity_actions)
            if run.enforced:
                working = step.texts
                intervened = True
                for k, v in step.counts.items():
                    counts[k] = counts.get(k, 0) + v
                deciding = run

    latency = (time.perf_counter() - started) * 1000
    if blocked_reason:
        return ManagedOutcome(
            "BLOCKED",
            texts,
            blocked_reason,
            counts,
            entity_actions,
            applied_regime,
            runs,
            deciding,
            latency,
        )
    if intervened:
        return ManagedOutcome(
            "GUARDRAIL_INTERVENED",
            working,
            None,
            counts,
            entity_actions,
            applied_regime,
            runs,
            deciding,
            latency,
        )
    return ManagedOutcome("NONE", texts, None, counts, entity_actions, applied_regime, runs, None, latency)
