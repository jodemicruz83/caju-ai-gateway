"""Guardrails management UI: logout and session behavior (static checks)."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AUTH_TS = ROOT / "frontend" / "src" / "auth.ts"
APP_TSX = ROOT / "frontend" / "src" / "App.tsx"
PORTAL_TSX = ROOT / "frontend" / "src" / "PortalAuth.tsx"
SECURITY_TSX = ROOT / "frontend" / "src" / "SecurityPage.tsx"


def test_sign_out_calls_portal_logout() -> None:
    text = AUTH_TS.read_text(encoding="utf-8")
    assert "export async function signOut" in text
    assert "/api/auth/logout" in text
    assert "credentials: \"include\"" in text
    assert "caju_tenant_admin_api_key" in text
    assert "res.status === 401 || res.status === 403" in text


def test_sidebar_sign_out_visible_when_authenticated() -> None:
    app = APP_TSX.read_text(encoding="utf-8")
    portal = PORTAL_TSX.read_text(encoding="utf-8")
    assert "signOut" in app
    assert "Sign out" in app
    assert "session.email" in app
    assert '"security"' in app or "'security'" in app
    assert "SecurityPage" in app
    assert "SecurityRecovery" not in app
    assert "Sign in to Caju Guardrails" in portal
    assert "ApiKeyGate" not in portal


def test_security_page_covers_account_actions() -> None:
    text = SECURITY_TSX.read_text(encoding="utf-8")
    assert "PageShell" in text
    assert "/api/auth/change-password" in text
    assert "/api/auth/2fa/recovery-codes/regenerate" in text
    assert "Copy all codes" in text