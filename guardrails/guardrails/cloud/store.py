"""Control-plane store: SQLite (local), Postgres, or DynamoDB (Lambda-ready)."""

from __future__ import annotations

import os
import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol, Union

from guardrails.cloud.dynamodb_store import DynamoCloudStore

_SCHEMA = """
CREATE TABLE IF NOT EXISTS organizations (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  plan TEXT NOT NULL,
  residency TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  name TEXT NOT NULL,
  profile TEXT NOT NULL,
  features_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  project_id TEXT NOT NULL,
  name TEXT NOT NULL,
  key_hash TEXT NOT NULL,
  key_prefix TEXT NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS usage_events (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  project_id TEXT NOT NULL,
  action TEXT NOT NULL,
  input_type TEXT NOT NULL,
  latency_ms REAL NOT NULL,
  created_at TEXT NOT NULL,
  created_epoch REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS billing_events (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  scans INTEGER NOT NULL,
  stripe_status TEXT NOT NULL,
  created_at TEXT NOT NULL
);
"""


class CloudStore(Protocol):
    backend: str
    url: str

    def create_organization(
        self,
        *,
        org_id: str,
        name: str,
        email: str,
        plan: str,
        residency: str,
        created_at: str,
    ) -> None: ...

    def create_project(
        self,
        *,
        project_id: str,
        org_id: str,
        name: str,
        profile: str,
        features_json: str,
        created_at: str,
    ) -> None: ...

    def create_api_key(
        self,
        *,
        key_id: str,
        org_id: str,
        project_id: str,
        name: str,
        key_hash: str,
        key_prefix: str,
        revoked: int,
        created_at: str,
    ) -> None: ...

    def lookup_api_key(self, key_hash: str) -> Optional[Dict[str, Any]]: ...

    def update_project_profile(self, project_id: str, org_id: str, profile: str) -> None: ...

    def count_usage_since(self, org_id: str, since_epoch: float) -> int: ...

    def add_usage_event(
        self,
        *,
        event_id: str,
        org_id: str,
        project_id: str,
        action: str,
        input_type: str,
        latency_ms: float,
        created_at: str,
        created_epoch: float,
    ) -> None: ...

    def purge_usage_before(self, org_id: str, cutoff_epoch: float) -> None: ...

    def add_billing_event(
        self,
        *,
        event_id: str,
        org_id: str,
        scans: int,
        stripe_status: str,
        created_at: str,
    ) -> None: ...

    def list_billing_events(self, org_id: Optional[str] = None) -> List[Dict[str, Any]]: ...

    def dump_text(self) -> str: ...


class SqlCloudStore:
    """SQLite or Postgres backend (Community / local). Not safe across Lambda instances."""

    def __init__(self, url: str) -> None:
        self.url = url
        self._lock = threading.RLock()
        if url.startswith("postgres"):
            self.backend = "postgres"
            try:
                import psycopg  # type: ignore
            except ImportError as exc:
                raise RuntimeError(
                    "Postgres requires psycopg. pip install 'psycopg[binary]'"
                ) from exc
            self._pg = psycopg.connect(url, autocommit=True)
            self._sql = None
        else:
            self.backend = "sqlite"
            path = url.removeprefix("sqlite:///")
            if path in (":memory:", ""):
                self._sql = sqlite3.connect(
                    "file:cajucloud?mode=memory&cache=shared",
                    uri=True,
                    check_same_thread=False,
                )
            else:
                Path(path).parent.mkdir(parents=True, exist_ok=True)
                self._sql = sqlite3.connect(path, check_same_thread=False)
            self._sql.row_factory = sqlite3.Row
            self._pg = None
        self._init()

    def _init(self) -> None:
        statements = [s.strip() for s in _SCHEMA.split(";") if s.strip()]
        for statement in statements:
            self._execute(statement)

    def _execute(self, sql: str, params: tuple = ()) -> List[dict]:
        with self._lock:
            if self.backend == "postgres":
                cur = self._pg.cursor()
                cur.execute(sql.replace("?", "%s"), params)
                if cur.description:
                    cols = [d[0] for d in cur.description]
                    return [dict(zip(cols, row)) for row in cur.fetchall()]
                return []
            cur = self._sql.execute(sql, params)
            self._sql.commit()
            if cur.description:
                return [dict(row) for row in cur.fetchall()]
            return []

    def create_organization(
        self,
        *,
        org_id: str,
        name: str,
        email: str,
        plan: str,
        residency: str,
        created_at: str,
    ) -> None:
        self._execute(
            "INSERT INTO organizations (id, name, email, plan, residency, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (org_id, name, email, plan, residency, created_at),
        )

    def create_project(
        self,
        *,
        project_id: str,
        org_id: str,
        name: str,
        profile: str,
        features_json: str,
        created_at: str,
    ) -> None:
        self._execute(
            """
            INSERT INTO projects (id, org_id, name, profile, features_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (project_id, org_id, name, profile, features_json, created_at),
        )

    def create_api_key(
        self,
        *,
        key_id: str,
        org_id: str,
        project_id: str,
        name: str,
        key_hash: str,
        key_prefix: str,
        revoked: int,
        created_at: str,
    ) -> None:
        self._execute(
            """
            INSERT INTO api_keys (id, org_id, project_id, name, key_hash, key_prefix, revoked, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (key_id, org_id, project_id, name, key_hash, key_prefix, revoked, created_at),
        )

    def lookup_api_key(self, key_hash: str) -> Optional[Dict[str, Any]]:
        rows = self._execute(
            """
            SELECT k.id AS key_id, k.org_id, k.project_id, k.revoked,
                   o.plan, o.residency, p.profile
            FROM api_keys k
            JOIN organizations o ON o.id = k.org_id
            JOIN projects p ON p.id = k.project_id
            WHERE k.key_hash = ?
            """,
            (key_hash,),
        )
        return rows[0] if rows else None

    def update_project_profile(self, project_id: str, org_id: str, profile: str) -> None:
        self._execute(
            "UPDATE projects SET profile = ? WHERE id = ? AND org_id = ?",
            (profile, project_id, org_id),
        )

    def count_usage_since(self, org_id: str, since_epoch: float) -> int:
        rows = self._execute(
            "SELECT COUNT(*) AS n FROM usage_events WHERE org_id = ? AND created_epoch >= ?",
            (org_id, since_epoch),
        )
        return int(rows[0]["n"]) if rows else 0

    def add_usage_event(
        self,
        *,
        event_id: str,
        org_id: str,
        project_id: str,
        action: str,
        input_type: str,
        latency_ms: float,
        created_at: str,
        created_epoch: float,
    ) -> None:
        self._execute(
            """
            INSERT INTO usage_events
            (id, org_id, project_id, action, input_type, latency_ms, created_at, created_epoch)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                org_id,
                project_id,
                action,
                input_type,
                latency_ms,
                created_at,
                created_epoch,
            ),
        )

    def purge_usage_before(self, org_id: str, cutoff_epoch: float) -> None:
        self._execute(
            "DELETE FROM usage_events WHERE org_id = ? AND created_epoch < ?",
            (org_id, cutoff_epoch),
        )

    def add_billing_event(
        self,
        *,
        event_id: str,
        org_id: str,
        scans: int,
        stripe_status: str,
        created_at: str,
    ) -> None:
        self._execute(
            """
            INSERT INTO billing_events (id, org_id, scans, stripe_status, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (event_id, org_id, scans, stripe_status, created_at),
        )

    def list_billing_events(self, org_id: Optional[str] = None) -> List[Dict[str, Any]]:
        if org_id:
            return self._execute(
                "SELECT * FROM billing_events WHERE org_id = ?",
                (org_id,),
            )
        return self._execute("SELECT * FROM billing_events")

    def dump_text(self) -> str:
        chunks = []
        for table in ("organizations", "projects", "api_keys", "usage_events", "billing_events"):
            rows = self._execute(f"SELECT * FROM {table}")
            chunks.append(f"{table}:{rows}")
        return "\n".join(chunks)


Store = Union[SqlCloudStore, DynamoCloudStore]


def database_url() -> str:
    return os.environ.get("CAJU_DATABASE_URL", "sqlite:///./data/caju_cloud.sqlite")


def open_store(url: Optional[str] = None) -> Store:
    resolved = url or database_url()
    if resolved.startswith("dynamodb://"):
        return DynamoCloudStore(resolved)
    return SqlCloudStore(resolved)


def reset_memory_store_for_tests(store: Store) -> None:
    if getattr(store, "backend", None) == "sqlite" and isinstance(store, SqlCloudStore):
        for table in ("billing_events", "usage_events", "api_keys", "projects", "organizations"):
            store._execute(f"DELETE FROM {table}")
        return
    if getattr(store, "backend", None) == "dynamodb" and getattr(store, "memory", False):
        # Clear in-memory Dynamo stand-in.
        client = store._client
        items = client.scan(TableName=store.table_name).get("Items") or []
        for item in items:
            client.delete_item(
                TableName=store.table_name,
                Key={"pk": item["pk"], "sk": item["sk"]},
            )
