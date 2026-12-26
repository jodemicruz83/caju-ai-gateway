"""Load connector configs (optional; v6 pipeline does not require them)."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, List

import yaml

from guardrails.connectors.base import BaseConnector, ConnectorConfig
from guardrails.engine import GuardrailsEngine

_ENV_PATTERN = re.compile(r"\$\{([^}:]+)(?::-([^}]*))?\}")


def _expand_env(value: str) -> str:
    def repl(match: re.Match[str]) -> str:
        key = match.group(1)
        default = match.group(2) if match.group(2) is not None else ""
        return os.environ.get(key, default)

    return _ENV_PATTERN.sub(repl, value)


def _walk_expand(obj: Any) -> Any:
    if isinstance(obj, str):
        return _expand_env(obj)
    if isinstance(obj, list):
        return [_walk_expand(i) for i in obj]
    if isinstance(obj, dict):
        return {k: _walk_expand(v) for k, v in obj.items()}
    return obj


def load_connector_configs(path: Path | None = None) -> List[ConnectorConfig]:
    base = Path(__file__).resolve().parent.parent.parent / "config" / "connectors.yaml"
    target = path or base
    if not target.is_file():
        return []
    raw = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
    raw = _walk_expand(raw)
    configs: List[ConnectorConfig] = []
    items = raw.get("subguardrails") or raw.get("connectors") or []
    for item in items:
        options = {
            k: v
            for k, v in item.items()
            if k not in {"id", "type", "enabled", "mode", "description", "permissions"}
        }
        configs.append(
            ConnectorConfig(
                id=str(item["id"]),
                type=str(item.get("type", item["id"])),
                enabled=bool(item.get("enabled", True)),
                mode=item.get("mode", "in_process"),
                description=str(item.get("description", "")),
                permissions=list(item.get("permissions") or []),
                options=options,
            )
        )
    return configs


def build_connectors(engine: GuardrailsEngine, path: Path | None = None) -> List[BaseConnector]:
    """v6: connectors are optional; return empty list (pipeline is unified)."""
    _ = engine, path
    return []
