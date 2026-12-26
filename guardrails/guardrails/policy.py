"""Policy-as-config: YAML profiles for entity actions and thresholds."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Literal, Mapping

import yaml


class EntityAction(str, Enum):
    ALLOW = "allow"
    MASK = "mask"
    BLOCK = "block"
    PSEUDONYMIZE = "pseudonymize-reversible"


@dataclass(frozen=True)
class EntityRule:
    action: EntityAction
    threshold: float = 0.5


@dataclass
class InjectionPolicy:
    enabled: bool = True
    block_on_match: bool = True


@dataclass
class SecretsPolicy:
    action: Literal["mask", "block"] = "mask"


@dataclass
class OutputPolicy:
    html_action: Literal["sanitize", "block"] = "sanitize"
    sql_action: Literal["block", "allow"] = "block"


@dataclass
class GuardrailPolicy:
    name: str
    language: str = "pt"
    entities: Dict[str, EntityRule] = field(default_factory=dict)
    injection: InjectionPolicy = field(default_factory=InjectionPolicy)
    secrets: SecretsPolicy = field(default_factory=SecretsPolicy)
    output: OutputPolicy = field(default_factory=OutputPolicy)


def _parse_entity_rules(raw: Mapping[str, Any]) -> Dict[str, EntityRule]:
    rules: Dict[str, EntityRule] = {}
    for entity, cfg in (raw or {}).items():
        if isinstance(cfg, str):
            rules[entity] = EntityRule(action=EntityAction(cfg))
            continue
        if not isinstance(cfg, dict):
            continue
        action = EntityAction(cfg.get("action", "mask"))
        threshold = float(cfg.get("threshold", 0.5))
        rules[entity] = EntityRule(action=action, threshold=threshold)
    return rules


def load_policy(path: Path) -> GuardrailPolicy:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    injection_raw = data.get("injection") or {}
    injection = InjectionPolicy(
        enabled=bool(injection_raw.get("enabled", True)),
        block_on_match=bool(injection_raw.get("block_on_match", True)),
    )
    secrets_raw = data.get("secrets") or {}
    secrets_action = str(secrets_raw.get("action", "mask")).lower()
    if secrets_action not in ("mask", "block"):
        secrets_action = "mask"
    output_raw = data.get("output") or {}
    html_action = str(output_raw.get("html_action", "sanitize")).lower()
    if html_action not in ("sanitize", "block"):
        html_action = "sanitize"
    sql_action = str(output_raw.get("sql_action", "block")).lower()
    if sql_action not in ("block", "allow"):
        sql_action = "block"
    return GuardrailPolicy(
        name=str(data.get("profile", path.stem)),
        language=str(data.get("language", "pt")),
        entities=_parse_entity_rules(data.get("entities", {})),
        injection=injection,
        secrets=SecretsPolicy(action=secrets_action),  # type: ignore[arg-type]
        output=OutputPolicy(html_action=html_action, sql_action=sql_action),  # type: ignore[arg-type]
    )


def default_rule_for_entity(entity: str) -> EntityRule:
    return EntityRule(action=EntityAction.MASK, threshold=0.5)


def resolve_profile_path(profile: str, config_dir: Path | None = None) -> Path:
    base = config_dir or Path(__file__).resolve().parent.parent / "config" / "profiles"
    return base / f"{profile}.yaml"
