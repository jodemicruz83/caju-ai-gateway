"""OWASP catalog + coverage wiring."""

from guardrails.catalog import DETECTORS, OWASP_CATEGORIES, catalog_payload


def test_catalog_has_ten_owasp_categories():
    assert len(OWASP_CATEGORIES) == 10
    assert {c["id"] for c in OWASP_CATEGORIES} == {f"LLM{i:02d}" for i in range(1, 11)}


def test_detectors_have_owasp_tags():
    assert DETECTORS
    for d in DETECTORS:
        assert d.owasp
        assert d.stage in ("input", "output", "both")
        assert all(tag.startswith("LLM") for tag in d.owasp)


def test_catalog_payload_shape():
    payload = catalog_payload()
    assert payload["version"] == "0.6.0"
    assert "detectors" in payload
    assert "coverage" in payload
