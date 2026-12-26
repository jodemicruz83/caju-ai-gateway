"""Default native + platform guardrail presets per tenant."""

from __future__ import annotations

import uuid

from guardrails.tenancy.native_presets import (
    CAJU_NATIVE_PRESETS,
    PLATFORM_ENGINE_PRESETS,
    PRESET_KEY,
    bootstrap_known_tenants,
    ensure_native_and_platform_presets,
)
from guardrails.tenancy.provisioning import provision_tenant_assets

from tests.conftest import client, platform_headers
from tests.test_v65_h20_h21 import _create_tenant

_EXPECTED_NATIVE_KEYS = {p["preset_key"] for p in CAJU_NATIVE_PRESETS}
_EXPECTED_PLATFORM_KEYS = {t[0] for t in PLATFORM_ENGINE_PRESETS}


def _preset_keys_from_api(tenant_id: str, headers: dict) -> set[str]:
    res = client.get(f"/api/managed/guardrails?tenant_id={tenant_id}", headers=headers)
    assert res.status_code == 200, res.text
    keys: set[str] = set()
    for g in res.json()["guardrails"]:
        key = g["config"].get(PRESET_KEY)
        if key:
            keys.add(str(key))
    return keys


def test_new_tenant_managed_catalog_has_all_presets(platform_headers: dict) -> None:
    body = _create_tenant(platform_headers, name=f"native-{uuid.uuid4().hex[:6]}")
    tid = body["id"]
    keys = _preset_keys_from_api(tid, platform_headers)
    assert _EXPECTED_NATIVE_KEYS <= keys
    assert _EXPECTED_PLATFORM_KEYS <= keys
    again = provision_tenant_assets(tid, issue_app_key=False)
    assert again.get("created") == {}
    keys2 = _preset_keys_from_api(tid, platform_headers)
    assert keys2 == keys


def test_bootstrap_default_idempotent(platform_headers: dict) -> None:
    bootstrap_known_tenants()
    keys1 = _preset_keys_from_api("default", platform_headers)
    bootstrap_known_tenants()
    keys2 = _preset_keys_from_api("default", platform_headers)
    assert _EXPECTED_NATIVE_KEYS <= keys2
    assert _EXPECTED_PLATFORM_KEYS <= keys2
    assert keys2 == keys1


def test_patch_always_on_quick_toggle(platform_headers: dict) -> None:
    body = _create_tenant(platform_headers, name=f"toggle-{uuid.uuid4().hex[:6]}")
    tid = body["id"]
    ensure_native_and_platform_presets(tid)
    listed = client.get(f"/api/guardrails?tenant_id={tid}", headers=platform_headers).json()["guardrails"]
    pii = next(g for g in listed if g["config"].get(PRESET_KEY) == "caju_native_pii")
    assert pii["always_on"] is True
    off = client.patch(
        f"/api/guardrails/{pii['id']}/always-on?tenant_id={tid}",
        json={"always_on": False},
        headers=platform_headers,
    )
    assert off.status_code == 200
    assert off.json()["always_on"] is False