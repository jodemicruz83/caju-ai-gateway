from pathlib import Path

from guardrails.features import FeatureStore


def test_feature_toggle_persists(tmp_path: Path) -> None:
    store = FeatureStore(path=tmp_path / "features.json")
    assert store.is_enabled("pii_masking") is True
    updated = store.set_feature("pii_masking", False)
    assert updated.enabled is False
    reloaded = FeatureStore(path=tmp_path / "features.json")
    assert reloaded.is_enabled("pii_masking") is False


def test_set_profile(tmp_path: Path) -> None:
    store = FeatureStore(path=tmp_path / "features.json")
    store.set_profile("strict")
    assert store.get().active_profile == "strict"