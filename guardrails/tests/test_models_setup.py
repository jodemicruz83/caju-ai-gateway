import pytest

import guardrails.models_setup as ms


def test_en_falls_back_to_pt_model_when_en_missing(monkeypatch):
    monkeypatch.setattr(ms, "installed", lambda n: n == ms.PT_MODEL)
    assert ms.nlp_models() == [
        {"lang_code": "en", "model_name": "pt_core_news_sm"},
        {"lang_code": "pt", "model_name": "pt_core_news_sm"},
    ]
    monkeypatch.setattr(ms, "installed", lambda n: True)
    assert ms.nlp_models()[0]["model_name"] == "en_core_web_sm"


def test_missing_pt_model_without_download_fails_clearly(monkeypatch):
    monkeypatch.setattr(ms, "installed", lambda n: False)
    monkeypatch.setenv("CAJU_DOWNLOAD_PT_MODEL", "0")
    with pytest.raises(RuntimeError, match="is not installed"):
        ms.ensure_pt_model()


def test_failed_download_fails_clearly(monkeypatch):
    monkeypatch.setattr(ms, "installed", lambda n: False)
    monkeypatch.setenv("CAJU_DOWNLOAD_PT_MODEL", "1")
    monkeypatch.setattr(ms, "PT_MODEL_URL", "http://127.0.0.1:9/none.whl")
    with pytest.raises(RuntimeError, match="Failed to download spaCy model pt_core_news_sm==3.8.0"):
        ms.ensure_pt_model()


def test_pt_model_version_is_pinned():
    from importlib import metadata

    assert ms.PT_MODEL_VERSION == "3.8.0"
    assert metadata.version("pt_core_news_sm") == "3.8.0"
    assert "pt_core_news_sm-3.8.0" in ms.PT_MODEL_URL
