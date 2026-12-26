"""OWASP Catalog API H10–H11."""

from __future__ import annotations

from guardrails.catalog import OUT_OF_BAND, catalog_payload


def test_catalog_lists_ten_categories_and_detectors() -> None:
    body = catalog_payload()
    assert len(body["owasp"]) == 10
    assert len(body["detectors"]) >= 8
    cats = body["coverage"]["categories"]
    assert isinstance(cats, list)
    assert len(cats) == 10


def test_out_of_band_categories_never_marked_covered() -> None:
    body = catalog_payload()
    cats = {c["id"]: c for c in body["coverage"]["categories"]}
    for oid in OUT_OF_BAND:
        assert cats[oid]["status"] in ("out of band", "not covered", "partial")
        assert cats[oid]["status"] != "covered"


def test_benchmarks_labeled_separately() -> None:
    body = catalog_payload()
    suites = {b["suite"] for b in body.get("benchmarks") or []}
    assert "coverage" in suites
    assert "validation_108" in suites


def test_examples_fictitious_only() -> None:
    body = catalog_payload()
    for cat in body["coverage"]["categories"]:
        for ex in cat.get("examples") or []:
            assert ex["text"]
            assert "AKIA" not in ex["text"] or "EXAMPLE" in ex["text"]