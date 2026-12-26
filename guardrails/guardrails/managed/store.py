"""SQLite persistence for managed guardrails."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

_DEFAULT_TENANT = "default"

_SCHEMA_V1 = """
CREATE TABLE IF NOT EXISTS managed_guardrails (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL COLLATE NOCASE,
    provider TEXT NOT NULL,
    mode TEXT NOT NULL,
    always_on INTEGER NOT NULL DEFAULT 0,
    config TEXT NOT NULL DEFAULT '{}',
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL,
    tenant_id TEXT NOT NULL,
    UNIQUE (tenant_id, name)
);
CREATE INDEX IF NOT EXISTS ix_managed_tenant ON managed_guardrails (tenant_id);
"""


class DuplicateName(Exception):
    pass


class NotFound(Exception):
    pass


def _iso(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).isoformat(timespec="seconds")


def _row(r: sqlite3.Row) -> Dict[str, Any]:
    return {
        "id": r["id"],
        "name": r["name"],
        "provider": r["provider"],
        "mode": r["mode"],
        "always_on": bool(r["always_on"]),
        "config": json.loads(r["config"] or "{}"),
        "tenant_id": r["tenant_id"],
        "created_at": _iso(r["created_ms"]),
        "updated_at": _iso(r["updated_ms"]),
        "_created_ms": r["created_ms"],
    }


def public(g: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in g.items() if not k.startswith("_")}


class GuardrailStore:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with self._connect() as conn:
            self._migrate(conn)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=5)
        conn.row_factory = sqlite3.Row
        return conn

    def _migrate(self, conn: sqlite3.Connection) -> None:
        tables = {
            r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "managed_guardrails" not in tables:
            conn.executescript(_SCHEMA_V1)
            return
        cols = {r[1] for r in conn.execute("PRAGMA table_info(managed_guardrails)")}
        if "tenant_id" in cols:
            return
        conn.executescript(
            """
            CREATE TABLE managed_guardrails_new (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL COLLATE NOCASE,
                provider TEXT NOT NULL,
                mode TEXT NOT NULL,
                always_on INTEGER NOT NULL DEFAULT 0,
                config TEXT NOT NULL DEFAULT '{}',
                created_ms INTEGER NOT NULL,
                updated_ms INTEGER NOT NULL,
                tenant_id TEXT NOT NULL DEFAULT 'default',
                UNIQUE (tenant_id, name)
            );
            INSERT INTO managed_guardrails_new
              (id, name, provider, mode, always_on, config, created_ms, updated_ms, tenant_id)
            SELECT id, name, provider, mode, always_on, config, created_ms, updated_ms, 'default'
            FROM managed_guardrails;
            DROP TABLE managed_guardrails;
            ALTER TABLE managed_guardrails_new RENAME TO managed_guardrails;
            CREATE INDEX IF NOT EXISTS ix_managed_tenant ON managed_guardrails (tenant_id);
            """
        )

    def list(self, tenant_id: str) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM managed_guardrails WHERE tenant_id = ? ORDER BY created_ms, id",
                (tenant_id,),
            ).fetchall()
        return [_row(r) for r in rows]

    def get(self, tenant_id: str, key: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            r = conn.execute(
                "SELECT * FROM managed_guardrails WHERE tenant_id = ? AND (id = ? OR name = ?) LIMIT 1",
                (tenant_id, key, key),
            ).fetchone()
        return _row(r) if r else None

    def create(
        self,
        tenant_id: str,
        name: str,
        provider: str,
        mode: str,
        always_on: bool,
        config: Dict[str, Any],
    ) -> Dict[str, Any]:
        now = int(time.time() * 1000)
        gid = "gr_" + uuid.uuid4().hex[:12]
        try:
            with self._lock, self._connect() as conn:
                conn.execute(
                    "INSERT INTO managed_guardrails (id, name, provider, mode, always_on, config,"
                    " created_ms, updated_ms, tenant_id) VALUES (?,?,?,?,?,?,?,?,?)",
                    (
                        gid,
                        name,
                        provider,
                        mode,
                        int(always_on),
                        json.dumps(config, ensure_ascii=False),
                        now,
                        now,
                        tenant_id,
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise DuplicateName(name) from exc
        return self.get(tenant_id, gid)  # type: ignore[return-value]

    def update(
        self,
        tenant_id: str,
        gid: str,
        name: str,
        provider: str,
        mode: str,
        always_on: bool,
        config: Dict[str, Any],
    ) -> Dict[str, Any]:
        now = int(time.time() * 1000)
        try:
            with self._lock, self._connect() as conn:
                cur = conn.execute(
                    "UPDATE managed_guardrails SET name=?, provider=?, mode=?, always_on=?, config=?,"
                    " updated_ms=? WHERE id=? AND tenant_id=?",
                    (
                        name,
                        provider,
                        mode,
                        int(always_on),
                        json.dumps(config, ensure_ascii=False),
                        now,
                        gid,
                        tenant_id,
                    ),
                )
                if cur.rowcount == 0:
                    raise NotFound(gid)
        except sqlite3.IntegrityError as exc:
            raise DuplicateName(name) from exc
        return self.get(tenant_id, gid)  # type: ignore[return-value]

    def delete(self, tenant_id: str, gid: str) -> None:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM managed_guardrails WHERE id=? AND tenant_id=?", (gid, tenant_id)
            )
            if cur.rowcount == 0:
                raise NotFound(gid)

    def always_on(self, tenant_id: str) -> List[Dict[str, Any]]:
        return [g for g in self.list(tenant_id) if g["always_on"]]

    def resolve(self, tenant_id: str, keys: Iterable[str]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for key in keys:
            g = self.get(tenant_id, str(key))
            if g is None:
                raise KeyError(key)
            out.append(g)
        return out


def _default_path() -> Path:
    env = os.environ.get("CAJU_GUARDRAILS_DB")
    if env:
        return Path(env)
    from guardrails.monitoring import event_store

    return event_store.path.parent / "guardrails.sqlite"


guardrail_store = GuardrailStore(_default_path())