"""SQLite tenants, API keys, audit log, and bootstrap."""

from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

Role = Literal["platform_admin", "tenant_admin", "tenant_app"]
UserRole = Literal["platform_admin", "tenant_admin"]
SessionStage = Literal[
    "password_change_required", "mfa_setup_required", "mfa_pending", "active"
]

_DEFAULT_TENANT_ID = "default"


_DEV_PEPPER = "dev-pepper-not-for-production"


def _pepper() -> str:
    return os.environ.get("CAJU_KEY_PEPPER", _DEV_PEPPER)


def validate_key_pepper_for_runtime() -> None:
    env = os.environ.get("CAJU_ENV", "dev").strip().lower()
    if env == "dev":
        return
    pepper = os.environ.get("CAJU_KEY_PEPPER", "").strip()
    if not pepper or pepper == _DEV_PEPPER:
        raise RuntimeError(
            f"CAJU_KEY_PEPPER é obrigatório e não pode ser o pepper de desenvolvimento quando "
            f"CAJU_ENV={env!r} (use CAJU_ENV=dev apenas em desenvolvimento local)"
        )


def hash_api_key(raw: str) -> str:
    return hmac.new(_pepper().encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).hexdigest()


def new_raw_key() -> str:
    return "caju_" + uuid.uuid4().hex


def _iso(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).isoformat(timespec="seconds")


_SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    created_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    tenant_id TEXT,
    role TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    key_prefix TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_ms INTEGER NOT NULL,
    last_used_ms INTEGER
);
CREATE INDEX IF NOT EXISTS ix_api_keys_hash ON api_keys (key_hash);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms INTEGER NOT NULL,
    tenant_id TEXT,
    key_prefix TEXT NOT NULL,
    role TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT
);
CREATE INDEX IF NOT EXISTS ix_audit_ts ON audit_log (ts_ms);
CREATE TABLE IF NOT EXISTS tenant_feature_overrides (
    tenant_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, feature_id)
);
CREATE INDEX IF NOT EXISTS ix_tenant_feature_overrides_tenant
    ON tenant_feature_overrides (tenant_id);
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    tenant_id TEXT NOT NULL,
    role TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    mfa_enrolled_ms INTEGER,
    disabled INTEGER NOT NULL DEFAULT 0,
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS user_totp (
    user_id TEXT PRIMARY KEY,
    secret_ciphertext TEXT NOT NULL,
    last_used_step INTEGER,
    created_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS recovery_codes (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    used_ms INTEGER,
    created_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_recovery_codes_user ON recovery_codes (user_id);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    csrf_token TEXT NOT NULL,
    stage TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL,
    revoked_ms INTEGER,
    ip TEXT,
    user_agent TEXT
);
CREATE INDEX IF NOT EXISTS ix_sessions_token ON sessions (token_hash);
CREATE TABLE IF NOT EXISTS auth_rate_limits (
    rate_key TEXT NOT NULL,
    failed_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_auth_rate_limits_key ON auth_rate_limits (rate_key, failed_at);
CREATE TABLE IF NOT EXISTS tenant_gateway_configs (
    tenant_id TEXT PRIMARY KEY,
    provider TEXT NOT NULL DEFAULT 'bedrock',
    region TEXT,
    upstream_base_url TEXT,
    gateway_public_url TEXT NOT NULL DEFAULT '',
    webhook_internal_url TEXT NOT NULL DEFAULT 'http://caju-guardrails-web:8080/v1/portkey/webhook',
    default_model TEXT NOT NULL DEFAULT 'meta.llama3-1-8b-instruct-v1:0',
    allowed_models TEXT NOT NULL DEFAULT '[]',
    provider_key_env TEXT,
    fallback_provider TEXT,
    fallback_default_model TEXT,
    fallback_allowed_models TEXT NOT NULL DEFAULT '[]',
    fallback_provider_key_env TEXT,
    before_request_enabled INTEGER NOT NULL DEFAULT 1,
    after_request_enabled INTEGER NOT NULL DEFAULT 1,
    deny_on_block INTEGER NOT NULL DEFAULT 1,
    fail_on_error INTEGER NOT NULL DEFAULT 0,
    timeout_ms INTEGER NOT NULL DEFAULT 5000,
    strict_open_ai_compliance INTEGER NOT NULL DEFAULT 1,
    updated_ms INTEGER NOT NULL
);
"""

_DEFAULT_GATEWAY_CONFIG: Dict[str, Any] = {
    "provider": "bedrock",
    "region": "sa-east-1",
    "upstream_base_url": None,
    "gateway_public_url": "",
    "webhook_internal_url": "http://caju-guardrails-web:8080/v1/portkey/webhook",
    "default_model": "meta.llama3-1-8b-instruct-v1:0",
    "allowed_models": [],
    "provider_key_env": None,
    "before_request_enabled": True,
    "after_request_enabled": True,
    "deny_on_block": True,
    "fail_on_error": False,
    "timeout_ms": 5000,
    "strict_open_ai_compliance": True,
}


@dataclass(frozen=True)
class ApiKeyRow:
    id: str
    tenant_id: Optional[str]
    role: Role
    key_prefix: str
    revoked: bool


class TenancyStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with self._connect() as conn:
            conn.executescript(_SCHEMA)
            self._migrate_gateway_v65(conn)
            self._migrate_product_features_v66(conn)
        self._ensure_default_tenant()
        self._bootstrap_platform_admin()

    def _migrate_product_features_v66(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS tenant_product_feature_overrides (
                tenant_id TEXT PRIMARY KEY,
                open_gateway INTEGER,
                updated_ms INTEGER NOT NULL
            )
            """
        )

    def get_product_feature_overrides(self, tenant_id: str) -> Optional[Dict[str, Optional[bool]]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT open_gateway FROM tenant_product_feature_overrides"
                " WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
        if not row:
            return None
        return {
            "open_gateway": None if row["open_gateway"] is None else bool(row["open_gateway"]),
        }

    def set_product_feature_overrides(
        self,
        tenant_id: str,
        *,
        open_gateway: Optional[bool] = None,
    ) -> Dict[str, Optional[bool]]:
        if self.get_tenant(tenant_id) is None:
            raise ValueError("tenant not found")
        now = int(time.time() * 1000)
        existing = self.get_product_feature_overrides(tenant_id) or {
            "open_gateway": None,
        }
        merged = {
            "open_gateway": open_gateway if open_gateway is not None else existing["open_gateway"],
        }
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO tenant_product_feature_overrides"
                " (tenant_id, open_gateway, updated_ms)"
                " VALUES (?,?,?)"
                " ON CONFLICT(tenant_id) DO UPDATE SET"
                " open_gateway=excluded.open_gateway,"
                " updated_ms=excluded.updated_ms",
                (
                    tenant_id,
                    None if merged["open_gateway"] is None else int(merged["open_gateway"]),
                    now,
                ),
            )
        return merged

    def _migrate_gateway_v65(self, conn: sqlite3.Connection) -> None:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(tenant_gateway_configs)").fetchall()}
        if "fallback_provider" not in cols:
            conn.execute("ALTER TABLE tenant_gateway_configs ADD COLUMN fallback_provider TEXT")
        if "fallback_default_model" not in cols:
            conn.execute("ALTER TABLE tenant_gateway_configs ADD COLUMN fallback_default_model TEXT")
        if "fallback_allowed_models" not in cols:
            conn.execute(
                "ALTER TABLE tenant_gateway_configs ADD COLUMN fallback_allowed_models TEXT NOT NULL DEFAULT '[]'"
            )
        if "fallback_provider_key_env" not in cols:
            conn.execute("ALTER TABLE tenant_gateway_configs ADD COLUMN fallback_provider_key_env TEXT")

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=5)
        conn.row_factory = sqlite3.Row
        return conn

    def _ensure_default_tenant(self) -> None:
        now = int(time.time() * 1000)
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO tenants (id, name, created_ms) VALUES (?,?,?)",
                (_DEFAULT_TENANT_ID, "default", now),
            )

    def _bootstrap_platform_admin(self) -> None:
        raw = os.environ.get("CAJU_BOOTSTRAP_ADMIN_KEY", "").strip()
        if not raw:
            return
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM api_keys WHERE role = 'platform_admin' AND revoked = 0 LIMIT 1"
            ).fetchone()
            if row:
                return
            now = int(time.time() * 1000)
            kid = "key_" + uuid.uuid4().hex[:12]
            conn.execute(
                "INSERT INTO api_keys (id, tenant_id, role, key_hash, key_prefix, revoked, created_ms)"
                " VALUES (?,?,?,?,?,0,?)",
                (kid, None, "platform_admin", hash_api_key(raw), raw[:8], now),
            )

    def lookup_key(self, raw: str) -> Optional[ApiKeyRow]:
        digest = hash_api_key(raw)
        with self._connect() as conn:
            r = conn.execute(
                "SELECT id, tenant_id, role, key_prefix, revoked FROM api_keys WHERE key_hash = ?",
                (digest,),
            ).fetchone()
        if not r:
            return None
        return ApiKeyRow(
            id=r["id"],
            tenant_id=r["tenant_id"],
            role=r["role"],  # type: ignore[arg-type]
            key_prefix=r["key_prefix"],
            revoked=bool(r["revoked"]),
        )

    def touch_key(self, key_id: str) -> None:
        now = int(time.time() * 1000)
        with self._lock, self._connect() as conn:
            conn.execute("UPDATE api_keys SET last_used_ms = ? WHERE id = ?", (now, key_id))

    def ensure_tenant(self, tenant_id: str, name: str) -> Dict[str, Any]:
        now = int(time.time() * 1000)
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT id, name, created_ms FROM tenants WHERE id = ?", (tenant_id,)).fetchone()
            if row:
                return {"id": row["id"], "name": row["name"], "created_at": _iso(row["created_ms"])}
            try:
                conn.execute(
                    "INSERT INTO tenants (id, name, created_ms) VALUES (?,?,?)",
                    (tenant_id, name, now),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"tenant id or name already exists: {tenant_id}") from exc
        return {"id": tenant_id, "name": name, "created_at": _iso(now)}

    def create_tenant(self, name: str) -> Dict[str, Any]:
        tid = "tn_" + uuid.uuid4().hex[:10]
        now = int(time.time() * 1000)
        with self._lock, self._connect() as conn:
            try:
                conn.execute(
                    "INSERT INTO tenants (id, name, created_ms) VALUES (?,?,?)", (tid, name, now)
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"tenant name already exists: {name}") from exc
        from guardrails.tenancy.provisioning import provision_tenant_assets

        provision = provision_tenant_assets(tid, issue_app_key=True)
        created = provision.get("created") or {}
        result: Dict[str, Any] = {"id": tid, "name": name, "created_at": _iso(now), "provisioned": created}
        key_blob = created.get("tenant_app_key")
        if isinstance(key_blob, dict) and key_blob.get("api_key"):
            result["tenant_app_key"] = key_blob
        return result

    def rotate_tenant_app_key(self, tenant_id: str) -> Dict[str, Any]:
        if self.get_tenant(tenant_id) is None:
            raise ValueError("tenant not found")
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE api_keys SET revoked = 1 WHERE tenant_id = ? AND role = 'tenant_app' AND revoked = 0",
                (tenant_id,),
            )
        return self.create_api_key(tenant_id, "tenant_app")

    def tenant_app_key_meta(self, tenant_id: str) -> Optional[Dict[str, Any]]:
        keys = [k for k in self.list_keys(tenant_id) if k["role"] == "tenant_app" and not k["revoked"]]
        if not keys:
            return None
        active = keys[-1]
        return {
            "id": active["id"],
            "key_prefix": active["key_prefix"],
            "created_at": active["created_at"],
            "last_used_at": active["last_used_at"],
        }

    def list_tenants(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT id, name, created_ms FROM tenants ORDER BY name").fetchall()
        return [{"id": r["id"], "name": r["name"], "created_at": _iso(r["created_ms"])} for r in rows]

    def get_tenant(self, tenant_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            r = conn.execute(
                "SELECT id, name, created_ms FROM tenants WHERE id = ?", (tenant_id,)
            ).fetchone()
        if not r:
            return None
        return {"id": r["id"], "name": r["name"], "created_at": _iso(r["created_ms"])}

    def create_api_key(self, tenant_id: Optional[str], role: Role) -> Dict[str, Any]:
        if role != "platform_admin" and not tenant_id:
            raise ValueError("tenant_id required for tenant roles")
        if role == "platform_admin":
            tenant_id = None
        raw = new_raw_key()
        now = int(time.time() * 1000)
        kid = "key_" + uuid.uuid4().hex[:12]
        with self._lock, self._connect() as conn:
            if tenant_id:
                if not conn.execute("SELECT 1 FROM tenants WHERE id = ?", (tenant_id,)).fetchone():
                    raise ValueError("tenant not found")
            conn.execute(
                "INSERT INTO api_keys (id, tenant_id, role, key_hash, key_prefix, revoked, created_ms)"
                " VALUES (?,?,?,?,?,0,?)",
                (kid, tenant_id, role, hash_api_key(raw), raw[:8], now),
            )
        return {
            "id": kid,
            "tenant_id": tenant_id,
            "role": role,
            "key_prefix": raw[:8],
            "api_key": raw,
            "created_at": _iso(now),
            "revoked": False,
        }

    def list_keys(self, tenant_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            if tenant_id:
                rows = conn.execute(
                    "SELECT id, tenant_id, role, key_prefix, revoked, created_ms, last_used_ms"
                    " FROM api_keys WHERE tenant_id = ? ORDER BY created_ms",
                    (tenant_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, tenant_id, role, key_prefix, revoked, created_ms, last_used_ms"
                    " FROM api_keys ORDER BY created_ms"
                ).fetchall()
        out = []
        for r in rows:
            out.append(
                {
                    "id": r["id"],
                    "tenant_id": r["tenant_id"],
                    "role": r["role"],
                    "key_prefix": r["key_prefix"],
                    "revoked": bool(r["revoked"]),
                    "created_at": _iso(r["created_ms"]),
                    "last_used_at": _iso(r["last_used_ms"]) if r["last_used_ms"] else None,
                }
            )
        return out

    def revoke_key(self, key_id: str) -> tuple[bool, Optional[str]]:
        """Returns (found, tenant_id). tenant_id may be None for platform_admin keys."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM api_keys WHERE id = ? AND revoked = 0", (key_id,)
            ).fetchone()
            if not row:
                return False, None
            conn.execute("UPDATE api_keys SET revoked = 1 WHERE id = ?", (key_id,))
            return True, row["tenant_id"]

    def list_audit(
        self,
        *,
        action: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            if action:
                rows = conn.execute(
                    "SELECT ts_ms, tenant_id, key_prefix, role, action, resource_type, resource_id"
                    " FROM audit_log WHERE action = ? ORDER BY ts_ms DESC LIMIT ?",
                    (action, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT ts_ms, tenant_id, key_prefix, role, action, resource_type, resource_id"
                    " FROM audit_log ORDER BY ts_ms DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [
            {
                "ts_ms": r["ts_ms"],
                "tenant_id": r["tenant_id"],
                "key_prefix": r["key_prefix"],
                "role": r["role"],
                "action": r["action"],
                "resource_type": r["resource_type"],
                "resource_id": r["resource_id"],
            }
            for r in rows
        ]

    def audit(
        self,
        *,
        tenant_id: Optional[str],
        key_prefix: str,
        role: str,
        action: str,
        resource_type: str,
        resource_id: Optional[str] = None,
    ) -> None:
        now = int(time.time() * 1000)
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_log (ts_ms, tenant_id, key_prefix, role, action, resource_type, resource_id)"
                " VALUES (?,?,?,?,?,?,?)",
                (now, tenant_id, key_prefix, role, action, resource_type, resource_id),
            )

    def get_feature_override(self, tenant_id: str, feature_id: str) -> Optional[bool]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT enabled FROM tenant_feature_overrides WHERE tenant_id = ? AND feature_id = ?",
                (tenant_id, feature_id),
            ).fetchone()
        if row is None:
            return None
        return bool(row["enabled"])

    def list_feature_overrides(self, tenant_id: str) -> Dict[str, bool]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT feature_id, enabled FROM tenant_feature_overrides WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchall()
        return {str(r["feature_id"]): bool(r["enabled"]) for r in rows}

    def set_feature_override(self, tenant_id: str, feature_id: str, enabled: bool) -> None:
        now = int(time.time() * 1000)
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO tenant_feature_overrides (tenant_id, feature_id, enabled, updated_ms)"
                " VALUES (?,?,?,?)"
                " ON CONFLICT(tenant_id, feature_id) DO UPDATE SET"
                " enabled = excluded.enabled, updated_ms = excluded.updated_ms",
                (tenant_id, feature_id, 1 if enabled else 0, now),
            )

    def clear_feature_override(self, tenant_id: str, feature_id: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "DELETE FROM tenant_feature_overrides WHERE tenant_id = ? AND feature_id = ?",
                (tenant_id, feature_id),
            )

    def default_gateway_config(self) -> Dict[str, Any]:
        return dict(_DEFAULT_GATEWAY_CONFIG)

    def get_gateway_config(self, tenant_id: str) -> Dict[str, Any]:
        import json

        defaults = self.default_gateway_config()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM tenant_gateway_configs WHERE tenant_id = ?", (tenant_id,)
            ).fetchone()
        if not row:
            return {
                **defaults,
                "tenant_id": tenant_id,
                "saved": False,
                "updated_at": None,
                "fallback_provider": None,
                "fallback_default_model": None,
                "fallback_allowed_models": [],
                "fallback_provider_key_env": None,
            }
        try:
            allowed = json.loads(row["allowed_models"] or "[]")
        except json.JSONDecodeError:
            allowed = []
        try:
            fallback_allowed = json.loads(row["fallback_allowed_models"] or "[]")
        except (json.JSONDecodeError, KeyError, IndexError):
            fallback_allowed = []
        keys = row.keys() if hasattr(row, "keys") else []
        return {
            "tenant_id": tenant_id,
            "saved": True,
            "updated_at": _iso(row["updated_ms"]),
            "provider": row["provider"],
            "region": row["region"],
            "upstream_base_url": row["upstream_base_url"],
            "gateway_public_url": row["gateway_public_url"],
            "default_model": row["default_model"],
            "allowed_models": allowed if isinstance(allowed, list) else [],
            "provider_key_env": row["provider_key_env"],
            "fallback_provider": row["fallback_provider"] if "fallback_provider" in keys else None,
            "fallback_default_model": row["fallback_default_model"] if "fallback_default_model" in keys else None,
            "fallback_allowed_models": fallback_allowed if isinstance(fallback_allowed, list) else [],
            "fallback_provider_key_env": row["fallback_provider_key_env"]
            if "fallback_provider_key_env" in keys
            else None,
            "webhook_internal_url": row["webhook_internal_url"],
            "before_request_enabled": bool(row["before_request_enabled"]),
            "after_request_enabled": bool(row["after_request_enabled"]),
            "deny_on_block": bool(row["deny_on_block"]),
            "fail_on_error": bool(row["fail_on_error"]),
            "timeout_ms": int(row["timeout_ms"]),
            "strict_open_ai_compliance": bool(row["strict_open_ai_compliance"]),
        }

    def save_gateway_config(self, tenant_id: str, config: Dict[str, Any]) -> Dict[str, Any]:
        import json

        if self.get_tenant(tenant_id) is None:
            raise ValueError("tenant not found")
        now = int(time.time() * 1000)
        allowed_json = json.dumps(config.get("allowed_models") or [])
        with self._lock, self._connect() as conn:
            fb_allowed_json = json.dumps(config.get("fallback_allowed_models") or [])
            conn.execute(
                "INSERT INTO tenant_gateway_configs ("
                " tenant_id, provider, region, upstream_base_url, gateway_public_url,"
                " webhook_internal_url, default_model, allowed_models, provider_key_env,"
                " fallback_provider, fallback_default_model, fallback_allowed_models, fallback_provider_key_env,"
                " before_request_enabled, after_request_enabled, deny_on_block, fail_on_error,"
                " timeout_ms, strict_open_ai_compliance, updated_ms"
                ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
                " ON CONFLICT(tenant_id) DO UPDATE SET"
                " provider=excluded.provider, region=excluded.region,"
                " upstream_base_url=excluded.upstream_base_url,"
                " gateway_public_url=excluded.gateway_public_url,"
                " webhook_internal_url=excluded.webhook_internal_url,"
                " default_model=excluded.default_model, allowed_models=excluded.allowed_models,"
                " provider_key_env=excluded.provider_key_env,"
                " fallback_provider=excluded.fallback_provider,"
                " fallback_default_model=excluded.fallback_default_model,"
                " fallback_allowed_models=excluded.fallback_allowed_models,"
                " fallback_provider_key_env=excluded.fallback_provider_key_env,"
                " before_request_enabled=excluded.before_request_enabled,"
                " after_request_enabled=excluded.after_request_enabled,"
                " deny_on_block=excluded.deny_on_block, fail_on_error=excluded.fail_on_error,"
                " timeout_ms=excluded.timeout_ms,"
                " strict_open_ai_compliance=excluded.strict_open_ai_compliance,"
                " updated_ms=excluded.updated_ms",
                (
                    tenant_id,
                    config["provider"],
                    config.get("region"),
                    config.get("upstream_base_url"),
                    config["gateway_public_url"],
                    config["webhook_internal_url"],
                    config["default_model"],
                    allowed_json,
                    config.get("provider_key_env"),
                    config.get("fallback_provider"),
                    config.get("fallback_default_model"),
                    fb_allowed_json,
                    config.get("fallback_provider_key_env"),
                    1 if config.get("before_request_enabled", True) else 0,
                    1 if config.get("after_request_enabled", True) else 0,
                    1 if config.get("deny_on_block", True) else 0,
                    1 if config.get("fail_on_error", False) else 0,
                    int(config.get("timeout_ms", 5000)),
                    1 if config.get("strict_open_ai_compliance", True) else 0,
                    now,
                ),
            )
        return self.get_gateway_config(tenant_id)

    def get_user_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        norm = email.strip().lower()
        with self._connect() as conn:
            r = conn.execute("SELECT * FROM users WHERE email = ?", (norm,)).fetchone()
        if not r:
            return None
        return dict(r)

    def get_user(self, user_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            r = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not r:
            return None
        return dict(r)

    def create_user(
        self,
        *,
        email: str,
        tenant_id: str,
        role: UserRole,
        password_hash: str,
        must_change_password: bool = False,
    ) -> Dict[str, Any]:
        if self.get_tenant(tenant_id) is None:
            raise ValueError("tenant not found")
        uid = "usr_" + uuid.uuid4().hex[:12]
        now = int(time.time() * 1000)
        norm = email.strip().lower()
        with self._lock, self._connect() as conn:
            try:
                conn.execute(
                    "INSERT INTO users (id, email, tenant_id, role, password_hash,"
                    " must_change_password, mfa_enabled, disabled, created_ms, updated_ms)"
                    " VALUES (?,?,?,?,?,?,0,0,?,?)",
                    (
                        uid,
                        norm,
                        tenant_id,
                        role,
                        password_hash,
                        1 if must_change_password else 0,
                        now,
                        now,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"email already exists: {norm}") from exc
        return self.get_user(uid)  # type: ignore[return-value]

    def list_users(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, email, tenant_id, role, must_change_password, mfa_enabled,"
                " disabled, created_ms, updated_ms FROM users ORDER BY email"
            ).fetchall()
        return [dict(r) for r in rows]

    def update_user_password(self, user_id: str, password_hash: str, *, clear_must_change: bool) -> None:
        now = int(time.time() * 1000)
        with self._lock, self._connect() as conn:
            if clear_must_change:
                conn.execute(
                    "UPDATE users SET password_hash = ?, must_change_password = 0, updated_ms = ?"
                    " WHERE id = ?",
                    (password_hash, now, user_id),
                )
            else:
                conn.execute(
                    "UPDATE users SET password_hash = ?, updated_ms = ? WHERE id = ?",
                    (password_hash, now, user_id),
                )

    def set_user_mfa_enabled(self, user_id: str, enabled: bool, enrolled_ms: Optional[int] = None) -> None:
        now = int(time.time() * 1000)
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE users SET mfa_enabled = ?, mfa_enrolled_ms = ?, updated_ms = ? WHERE id = ?",
                (1 if enabled else 0, enrolled_ms, now, user_id),
            )

    def upsert_user_totp(self, user_id: str, secret_ciphertext: str) -> None:
        now = int(time.time() * 1000)
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO user_totp (user_id, secret_ciphertext, last_used_step, created_ms)"
                " VALUES (?,?,NULL,?)"
                " ON CONFLICT(user_id) DO UPDATE SET"
                " secret_ciphertext = excluded.secret_ciphertext,"
                " last_used_step = NULL, created_ms = excluded.created_ms",
                (user_id, secret_ciphertext, now),
            )

    def get_user_totp(self, user_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            r = conn.execute("SELECT * FROM user_totp WHERE user_id = ?", (user_id,)).fetchone()
        return dict(r) if r else None

    def update_totp_last_step(self, user_id: str, step: int) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "UPDATE user_totp SET last_used_step = ? WHERE user_id = ?"
                " AND (last_used_step IS NULL OR last_used_step < ?)",
                (step, user_id, step),
            )
            return cur.rowcount == 1

    def clear_user_totp(self, user_id: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM user_totp WHERE user_id = ?", (user_id,))

    def insert_recovery_codes(self, user_id: str, code_hashes: List[str]) -> None:
        now = int(time.time() * 1000)
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM recovery_codes WHERE user_id = ? AND used_ms IS NULL", (user_id,))
            for h in code_hashes:
                rid = "rc_" + uuid.uuid4().hex[:12]
                conn.execute(
                    "INSERT INTO recovery_codes (id, user_id, code_hash, used_ms, created_ms)"
                    " VALUES (?,?,?,NULL,?)",
                    (rid, user_id, h, now),
                )

    def consume_recovery_code(self, user_id: str, code_hash: str) -> bool:
        now = int(time.time() * 1000)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT id FROM recovery_codes WHERE user_id = ? AND code_hash = ? AND used_ms IS NULL",
                (user_id, code_hash),
            ).fetchone()
            if not row:
                return False
            cur = conn.execute(
                "UPDATE recovery_codes SET used_ms = ? WHERE id = ? AND used_ms IS NULL",
                (now, row["id"]),
            )
            return cur.rowcount == 1

    def clear_recovery_codes(self, user_id: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM recovery_codes WHERE user_id = ?", (user_id,))

    def create_session(
        self,
        *,
        user_id: str,
        token_hash: str,
        csrf_token: str,
        stage: SessionStage,
        expires_ms: int,
        ip: Optional[str],
        user_agent: Optional[str],
    ) -> str:
        sid = "ses_" + uuid.uuid4().hex[:12]
        now = int(time.time() * 1000)
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO sessions (id, user_id, token_hash, csrf_token, stage,"
                " created_ms, last_seen_ms, expires_ms, revoked_ms, ip, user_agent)"
                " VALUES (?,?,?,?,?,?,?,?,NULL,?,?)",
                (sid, user_id, token_hash, csrf_token, stage, now, now, expires_ms, ip, user_agent),
            )
        return sid

    def get_session_by_token_hash(self, token_hash: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            r = conn.execute("SELECT * FROM sessions WHERE token_hash = ?", (token_hash,)).fetchone()
        return dict(r) if r else None

    def touch_session(self, session_id: str) -> None:
        now = int(time.time() * 1000)
        with self._lock, self._connect() as conn:
            conn.execute("UPDATE sessions SET last_seen_ms = ? WHERE id = ?", (now, session_id))

    def update_session_stage(self, session_id: str, stage: SessionStage) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("UPDATE sessions SET stage = ? WHERE id = ?", (stage, session_id))

    def update_session_credentials(
        self,
        session_id: str,
        *,
        token_hash: str,
        csrf_token: str,
        stage: SessionStage,
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE sessions SET token_hash = ?, csrf_token = ?, stage = ? WHERE id = ?",
                (token_hash, csrf_token, stage, session_id),
            )

    def auth_rate_reset_all(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM auth_rate_limits")

    def _auth_rate_prune(self, conn: sqlite3.Connection, rate_key: str, cutoff: float) -> None:
        conn.execute(
            "DELETE FROM auth_rate_limits WHERE rate_key = ? AND failed_at < ?",
            (rate_key, cutoff),
        )

    def auth_rate_count(self, rate_key: str, *, window_sec: float) -> int:
        cutoff = time.time() - window_sec
        with self._lock, self._connect() as conn:
            self._auth_rate_prune(conn, rate_key, cutoff)
            row = conn.execute(
                "SELECT COUNT(*) AS c FROM auth_rate_limits WHERE rate_key = ? AND failed_at >= ?",
                (rate_key, cutoff),
            ).fetchone()
        return int(row["c"]) if row else 0

    def auth_rate_record_failure(self, rate_key: str, *, window_sec: float) -> None:
        now = time.time()
        cutoff = now - window_sec
        with self._lock, self._connect() as conn:
            self._auth_rate_prune(conn, rate_key, cutoff)
            conn.execute(
                "INSERT INTO auth_rate_limits (rate_key, failed_at) VALUES (?, ?)",
                (rate_key, now),
            )

    def auth_rate_clear(self, rate_key: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM auth_rate_limits WHERE rate_key = ?", (rate_key,))

    def revoke_session(self, session_id: str) -> None:
        now = int(time.time() * 1000)
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE sessions SET revoked_ms = ? WHERE id = ? AND revoked_ms IS NULL",
                (now, session_id),
            )

    def revoke_user_sessions(self, user_id: str) -> None:
        now = int(time.time() * 1000)
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE sessions SET revoked_ms = ? WHERE user_id = ? AND revoked_ms IS NULL",
                (now, user_id),
            )

    def audit_portal(
        self,
        *,
        actor: str,
        tenant_id: Optional[str],
        role: str,
        action: str,
        ip: Optional[str] = None,
    ) -> None:
        prefix = actor[:8] if len(actor) >= 8 else actor
        self.audit(
            tenant_id=tenant_id,
            key_prefix=prefix,
            role=role,
            action=action,
            resource_type="portal_auth",
            resource_id=ip,
        )


def _db_path() -> Path:
    env = os.environ.get("CAJU_GUARDRAILS_DB")
    if env:
        return Path(env)
    from guardrails.monitoring import event_store

    return event_store.path.parent / "guardrails.sqlite"


tenancy_store = TenancyStore(_db_path())