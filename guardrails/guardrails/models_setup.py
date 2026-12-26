"""spaCy model availability: pt model pinned, optional en model, on-prem download at startup."""

from __future__ import annotations

import importlib.util
import logging
import os
import sys

PT_MODEL = "pt_core_news_sm"
PT_MODEL_VERSION = "3.8.0"
PT_MODEL_URL = (
    "https://github.com/explosion/spacy-models/releases/download/"
    f"{PT_MODEL}-{PT_MODEL_VERSION}/{PT_MODEL}-{PT_MODEL_VERSION}-py3-none-any.whl"
)
EN_MODEL = "en_core_web_sm"

_log = logging.getLogger("guardrails.models")


def installed(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


def ensure_pt_model() -> None:
    """Make sure the pinned pt model is present; download it from the official release if allowed."""
    if installed(PT_MODEL):
        return
    if os.environ.get("CAJU_DOWNLOAD_PT_MODEL", "0") != "1":
        raise RuntimeError(
            f"spaCy model {PT_MODEL}=={PT_MODEL_VERSION} is not installed and download is disabled "
            "(CAJU_DOWNLOAD_PT_MODEL != 1). Install the model before starting."
        )
    _log.warning("downloading %s==%s from the official release", PT_MODEL, PT_MODEL_VERSION)
    try:
        from spacy.cli.download import download

        download(PT_MODEL_URL)
    except (Exception, SystemExit) as exc:  # noqa: BLE001
        detail = str(exc) or type(exc).__name__
        if isinstance(exc, SystemExit):
            detail = "download refused or unavailable"
        raise RuntimeError(
            f"Failed to download spaCy model {PT_MODEL}=={PT_MODEL_VERSION} from the official release "
            f"({PT_MODEL_URL}): {detail}. The service will not start with an incomplete PII detector."
        ) from exc
    importlib.invalidate_caches()
    if not installed(PT_MODEL):
        raise RuntimeError(
            f"spaCy model {PT_MODEL}=={PT_MODEL_VERSION} was not available after download."
        )


def nlp_models() -> list[dict[str, str]]:
    """en uses en_core_web_sm when installed, otherwise the pt model serves the 'en' code."""
    en_name = EN_MODEL if installed(EN_MODEL) else PT_MODEL
    return [
        {"lang_code": "en", "model_name": en_name},
        {"lang_code": "pt", "model_name": PT_MODEL},
    ]


def main() -> None:
    try:
        ensure_pt_model()
    except RuntimeError as exc:
        print(f"[caju-guardrails] {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()