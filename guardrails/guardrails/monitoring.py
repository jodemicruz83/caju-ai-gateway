"""Persistent guardrail event log for the monitoring dashboard.

Stores only metadata (time, endpoint, outcome, reason, entity counts, latency,
profile, tenant/app ids, deciding detector). Never stores prompt or response text.
"""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from guardrails.catalog import primary_owasp_category

PERIODS_S = {"1h": 3600, "24h": 86400, "7d": 7 * 86400}
OUTCOMES = ("PASSED", "GUARDRAIL_INTERVENED", "BLOCKED", "RATE_LIMITED")
RETENTION_S = 30 * 86400
RECENT_LIMIT = 50

_SCHEMA = """
CREATE TABLE IF NOT EXISTS guardrail_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms INTEGER NOT NULL,
    endpoint TEXT NOT NULL,
    input_type TEXT NOT NULL,
    profile TEXT NOT NULL,
    outcome TEXT NOT NULL,
    blocked_reason TEXT,
    entity_counts TEXT NOT NULL DEFAULT '{}',
    latency_ms REAL NOT NULL,
    tenant_id TEXT,
    app_id TEXT,
    detector TEXT,
    guardrail TEXT,
    guardrail_hits TEXT,
    owasp_category TEXT,
    rate_limit_kind TEXT,
    entity_actions TEXT
);
CREATE INDEX IF NOT EXISTS ix_guardrail_events_ts ON guardrail_events (ts_ms);
CREATE INDEX IF NOT EXISTS ix_guardrail_events_tenant_ts ON guardrail_events (tenant_id, ts_ms);
"""


class TimeRangeError(ValueError):
    pass


def outcome_from_action(action: str) -> str:
    if action == "NONE":
        return "PASSED"
    if action == "RATE_LIMITED":
        return "RATE_LIMITED"
    return action


def _entity_actions_for_outcome(action: str, entity_counts: Dict[str, int]) -> Dict[str, str]:
    if not entity_counts:
        return {}
    default = "mask" if action in ("GUARDRAIL_INTERVENED", "NONE") else "block"
    if action == "BLOCKED":
        default = "block"
    return {str(k): default for k in entity_counts}


def _percentile(sorted_values: List[float], pct: float) -> Optional[float]:
    if not sorted_values:
        return None
    k = (len(sorted_values) - 1) * pct
    lo = int(k)
    hi = min(lo + 1, len(sorted_values) - 1)
    return round(sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (k - lo), 2)


def resolve_time_range(
    *,
    period: Optional[str],
    from_ms: Optional[int],
    to_ms: Optional[int],
    now_ms: int,
    retention_ms: int,
) -> Tuple[int, int, str]:
    """Return (since_ms, until_ms, period_label)."""
    if from_ms is not None or to_ms is not None:
        if from_ms is None or to_ms is None:
            raise TimeRangeError("from and to timestamps are both required for a custom range")
        if to_ms <= from_ms:
            raise TimeRangeError("to must be after from")
        if now_ms - from_ms > retention_ms:
            raise TimeRangeError("custom range exceeds configured retention window")
        if to_ms > now_ms + 60_000:
            raise TimeRangeError("to cannot be in the future")
        return from_ms, to_ms, "custom"
    p = period or "24h"
    if p not in PERIODS_S:
        raise TimeRangeError("period must be one of 1h, 24h, 7d")
    since = now_ms - PERIODS_S[p] * 1000
    return since, now_ms, p


class EventStore:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._writes = 0
        with self._connect() as conn:
            conn.executescript(_SCHEMA)
            cols = {r[1] for r in conn.execute("PRAGMA table_info(guardrail_events)")}
            for col in (
                "detector",
                "guardrail",
                "guardrail_hits",
                "owasp_category",
                "rate_limit_kind",
                "entity_actions",
            ):
                if col not in cols:
                    try:
                        conn.execute(f"ALTER TABLE guardrail_events ADD COLUMN {col} TEXT")
                    except sqlite3.OperationalError:
                        pass

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=5)
        conn.row_factory = sqlite3.Row
        return conn

    def record(
        self,
        *,
        endpoint: str,
        input_type: str,
        profile: str,
        action: str,
        blocked_reason: Optional[str],
        entity_counts: Dict[str, int],
        latency_ms: float,
        tenant_id: Optional[str] = None,
        app_id: Optional[str] = None,
        detector: Optional[str] = None,
        guardrail: Optional[str] = None,
        guardrail_hits: Optional[List[Dict[str, Any]]] = None,
        ts_ms: Optional[int] = None,
        rate_limit_kind: Optional[str] = None,
        entity_actions: Optional[Dict[str, str]] = None,
    ) -> None:
        rate_limited = action == "RATE_LIMITED"
        owasp = primary_owasp_category(
            detector, blocked_reason, rate_limited=rate_limited
        )
        actions = entity_actions or _entity_actions_for_outcome(action, entity_counts or {})
        row = (
            ts_ms if ts_ms is not None else int(time.time() * 1000),
            endpoint,
            input_type,
            profile,
            outcome_from_action(action),
            blocked_reason,
            json.dumps({str(k): int(v) for k, v in (entity_counts or {}).items()}),
            float(latency_ms),
            tenant_id,
            app_id,
            detector,
            guardrail,
            json.dumps(guardrail_hits, ensure_ascii=False) if guardrail_hits else None,
            owasp,
            rate_limit_kind,
            json.dumps(actions, ensure_ascii=False) if actions else None,
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO guardrail_events (ts_ms, endpoint, input_type, profile, outcome,"
                " blocked_reason, entity_counts, latency_ms, tenant_id, app_id, detector,"
                " guardrail, guardrail_hits, owasp_category, rate_limit_kind, entity_actions)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                row,
            )
            self._writes += 1
            if self._writes % 500 == 0:
                self._purge_expired(conn, tenant_id=None)

    def record_rate_limited(
        self,
        *,
        endpoint: str,
        input_type: str,
        profile: str,
        tenant_id: str,
        app_id: str,
        limit_kind: str,
        guardrail: Optional[str] = None,
    ) -> None:
        self.record(
            endpoint=endpoint,
            input_type=input_type,
            profile=profile,
            action="RATE_LIMITED",
            blocked_reason=f"rate_limit:{limit_kind}",
            entity_counts={},
            latency_ms=0.0,
            tenant_id=tenant_id,
            app_id=app_id,
            detector="excessive_consumption",
            guardrail=guardrail,
            rate_limit_kind=limit_kind,
        )

    def retention_ms_for_tenant(self, tenant_id: Optional[str]) -> int:
        return RETENTION_S * 1000

    def _purge_expired(self, conn: sqlite3.Connection, tenant_id: Optional[str]) -> None:
        now_ms = int(time.time() * 1000)
        tenants = conn.execute(
            "SELECT DISTINCT tenant_id FROM guardrail_events WHERE tenant_id IS NOT NULL"
        ).fetchall()
        seen = {r[0] for r in tenants}
        seen.add("default")
        for tid in seen:
            cutoff = now_ms - RETENTION_S * 1000
            conn.execute("DELETE FROM guardrail_events WHERE tenant_id = ? AND ts_ms < ?", (tid, cutoff))
        cutoff_global = now_ms - RETENTION_S * 1000
        conn.execute(
            "DELETE FROM guardrail_events WHERE tenant_id IS NULL AND ts_ms < ?", (cutoff_global,)
        )

    def purge_all_expired(self) -> int:
        """Delete events older than the fixed retention window."""

        with self._lock, self._connect() as conn:
            before = conn.execute("SELECT COUNT(*) FROM guardrail_events").fetchone()[0]
            self._purge_expired(conn, tenant_id=None)
            after = conn.execute("SELECT COUNT(*) FROM guardrail_events").fetchone()[0]
            removed = before - after
        return removed

    def entity_events_for_tenant(
        self,
        tenant_id: str,
        since_ms: int,
        until_ms: int,
    ) -> List[sqlite3.Row]:
        sql = (
            "SELECT entity_counts, entity_actions, guardrail FROM guardrail_events"
            " WHERE tenant_id = ? AND ts_ms >= ? AND ts_ms <= ?"
        )
        with self._connect() as conn:
            return conn.execute(sql, (tenant_id, since_ms, until_ms)).fetchall()

    def _aggregate_rows(
        self,
        rows: List[sqlite3.Row],
        *,
        since_ms: int,
        until_ms: int,
        period: str,
        bucket_ms: int,
    ) -> Dict[str, Any]:
        by_outcome = {o: 0 for o in OUTCOMES}
        reasons: Dict[str, int] = {}
        entities: Dict[str, int] = {}
        latencies: List[float] = []
        first_bucket = since_ms - (since_ms % bucket_ms)
        series: Dict[int, Dict[str, int]] = {}
        b = first_bucket
        while b <= until_ms:
            series[b] = {o: 0 for o in OUTCOMES}
            b += bucket_ms

        recent: List[Dict[str, Any]] = []
        by_guardrail: Dict[str, Dict[str, int]] = {}
        by_category: Dict[str, Dict[str, int]] = {}

        for r in rows:
            if r["guardrail"]:
                g = by_guardrail.setdefault(r["guardrail"], {o: 0 for o in OUTCOMES})
                g[r["outcome"]] = g.get(r["outcome"], 0) + 1
            outcome = r["outcome"]
            by_outcome[outcome] = by_outcome.get(outcome, 0) + 1
            cat_key = r["owasp_category"] or r["blocked_reason"] or r["detector"] or "unknown"
            cat = by_category.setdefault(cat_key, {o: 0 for o in OUTCOMES})
            cat[outcome] = cat.get(outcome, 0) + 1
            if r["blocked_reason"] and outcome == "BLOCKED":
                reasons[r["blocked_reason"]] = reasons.get(r["blocked_reason"], 0) + 1
            ents = json.loads(r["entity_counts"] or "{}")
            for k, v in ents.items():
                entities[k] = entities.get(k, 0) + int(v)
            latencies.append(float(r["latency_ms"]))
            bk = r["ts_ms"] - (r["ts_ms"] % bucket_ms)
            series.setdefault(bk, {o: 0 for o in OUTCOMES})
            series[bk][outcome] = series[bk].get(outcome, 0) + 1
            if len(recent) < RECENT_LIMIT:
                recent.append(_event_dict(r, ents))

        latencies.sort()

        def _guardrail_rows() -> List[Dict[str, Any]]:
            result = []
            for name, counts in sorted(
                by_guardrail.items(), key=lambda kv: -sum(kv[1].values())
            ):
                result.append(
                    {
                        "guardrail": name,
                        "total": sum(counts.values()),
                        "blocked": counts.get("BLOCKED", 0),
                        "intervened": counts.get("GUARDRAIL_INTERVENED", 0),
                        "rate_limited": counts.get("RATE_LIMITED", 0),
                        **counts,
                    }
                )
            return result

        def _category_rows() -> List[Dict[str, Any]]:
            result = []
            for key, counts in sorted(by_category.items(), key=lambda kv: -sum(kv[1].values())):
                result.append(
                    {
                        "category": key,
                        "total": sum(counts.values()),
                        "blocked": counts.get("BLOCKED", 0),
                        "intervened": counts.get("GUARDRAIL_INTERVENED", 0),
                        "rate_limited": counts.get("RATE_LIMITED", 0),
                        **counts,
                    }
                )
            return result

        return {
            "period": period,
            "since_ms": since_ms,
            "now_ms": until_ms,
            "bucket_seconds": bucket_ms // 1000,
            "total": len(rows),
            "by_outcome": by_outcome,
            "timeseries": [
                {"bucket_ms": k, **v}
                for k, v in sorted(series.items())
                if k >= first_bucket and k <= until_ms
            ],
            "top_blocked_reasons": [
                {"reason": k, "count": v}
                for k, v in sorted(reasons.items(), key=lambda kv: -kv[1])[:10]
            ],
            "entities": [
                {"entity": k, "count": v}
                for k, v in sorted(entities.items(), key=lambda kv: -kv[1])
            ],
            "latency_ms": {"p50": _percentile(latencies, 0.5), "p95": _percentile(latencies, 0.95)},
            "by_guardrail": _guardrail_rows(),
            "by_category": _category_rows(),
            "recent": recent,
        }

    def summary(
        self,
        period: str = "24h",
        now_ms: Optional[int] = None,
        tenant_id: Optional[str] = None,
        from_ms: Optional[int] = None,
        to_ms: Optional[int] = None,
        retention_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        now_ms = now_ms if now_ms is not None else int(time.time() * 1000)
        ret = retention_ms if retention_ms is not None else self.retention_ms_for_tenant(tenant_id)
        since_ms, until_ms, plabel = resolve_time_range(
            period=period,
            from_ms=from_ms,
            to_ms=to_ms,
            now_ms=now_ms,
            retention_ms=ret,
        )
        bucket_ms = 300_000 if plabel == "1h" else 3_600_000

        sql = (
            "SELECT ts_ms, endpoint, input_type, profile, outcome, blocked_reason,"
            " entity_counts, latency_ms, tenant_id, app_id, detector, guardrail,"
            " guardrail_hits, owasp_category, rate_limit_kind, entity_actions"
            " FROM guardrail_events WHERE ts_ms >= ? AND ts_ms <= ?"
        )
        args: List[Any] = [since_ms, until_ms]
        if tenant_id:
            sql += " AND tenant_id = ?"
            args.append(tenant_id)
        sql += " ORDER BY ts_ms DESC"
        with self._connect() as conn:
            rows = conn.execute(sql, args).fetchall()
        return self._aggregate_rows(
            rows, since_ms=since_ms, until_ms=until_ms, period=plabel, bucket_ms=bucket_ms
        )

    def events(
        self,
        period: str = "24h",
        outcome: Optional[str] = None,
        guardrail: Optional[str] = None,
        category: Optional[str] = None,
        limit: int = 200,
        offset: int = 0,
        now_ms: Optional[int] = None,
        tenant_id: Optional[str] = None,
        from_ms: Optional[int] = None,
        to_ms: Optional[int] = None,
        retention_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        now_ms = now_ms if now_ms is not None else int(time.time() * 1000)
        ret = retention_ms if retention_ms is not None else self.retention_ms_for_tenant(tenant_id)
        since_ms, until_ms, plabel = resolve_time_range(
            period=period,
            from_ms=from_ms,
            to_ms=to_ms,
            now_ms=now_ms,
            retention_ms=ret,
        )
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))

        sql = (
            "SELECT ts_ms, endpoint, input_type, profile, outcome, blocked_reason, entity_counts,"
            " latency_ms, tenant_id, app_id, detector, guardrail, guardrail_hits,"
            " owasp_category, rate_limit_kind, entity_actions"
            " FROM guardrail_events WHERE ts_ms >= ? AND ts_ms <= ?"
        )
        args: List[Any] = [since_ms, until_ms]
        if tenant_id:
            sql += " AND tenant_id = ?"
            args.append(tenant_id)
        if outcome in OUTCOMES:
            sql += " AND outcome = ?"
            args.append(outcome)
        if guardrail:
            sql += " AND guardrail = ?"
            args.append(guardrail)
        if category:
            sql += (
                " AND (owasp_category = ? OR blocked_reason = ? OR detector = ?)"
            )
            args.extend([category, category, category])
        count_sql = sql.replace(
            "SELECT ts_ms, endpoint, input_type, profile, outcome, blocked_reason, entity_counts,"
            " latency_ms, tenant_id, app_id, detector, guardrail, guardrail_hits,"
            " owasp_category, rate_limit_kind, entity_actions",
            "SELECT COUNT(*)",
        )
        sql += " ORDER BY ts_ms DESC LIMIT ? OFFSET ?"
        args_paged = list(args) + [limit, offset]
        with self._connect() as conn:
            total = conn.execute(count_sql, args).fetchone()[0]
            rows = conn.execute(sql, args_paged).fetchall()
            gsql = (
                "SELECT DISTINCT guardrail FROM guardrail_events WHERE guardrail IS NOT NULL"
                " AND ts_ms >= ? AND ts_ms <= ?"
            )
            gargs: List[Any] = [since_ms, until_ms]
            if tenant_id:
                gsql += " AND tenant_id = ?"
                gargs.append(tenant_id)
            gsql += " ORDER BY guardrail"
            names = [r[0] for r in conn.execute(gsql, gargs)]
        return {
            "period": plabel,
            "since_ms": since_ms,
            "now_ms": until_ms,
            "total": total,
            "offset": offset,
            "limit": limit,
            "events": [_event_dict(r, json.loads(r["entity_counts"] or "{}")) for r in rows],
            "guardrails": names,
        }


def tenancy_distinct_tenants() -> set[str]:
    from guardrails.tenancy.store import tenancy_store

    tenants = {t["id"] for t in tenancy_store.list_tenants()}
    tenants.add("default")
    return tenants


def _event_dict(r: sqlite3.Row, ents: Dict[str, Any]) -> Dict[str, Any]:
    hits = json.loads(r["guardrail_hits"]) if r["guardrail_hits"] else []
    actions = json.loads(r["entity_actions"]) if r["entity_actions"] else {}
    keys = r.keys()
    return {
        "ts_ms": r["ts_ms"],
        "endpoint": r["endpoint"],
        "input_type": r["input_type"],
        "profile": r["profile"],
        "outcome": r["outcome"],
        "blocked_reason": r["blocked_reason"],
        "entity_counts": ents,
        "entity_actions": actions,
        "latency_ms": round(float(r["latency_ms"]), 2),
        "tenant_id": r["tenant_id"] if "tenant_id" in keys else None,
        "app_id": r["app_id"] if "app_id" in keys else None,
        "detector": r["detector"],
        "guardrail": r["guardrail"],
        "guardrail_hits": hits,
        "owasp_category": r["owasp_category"] if "owasp_category" in keys else None,
        "rate_limit_kind": r["rate_limit_kind"] if "rate_limit_kind" in keys else None,
        "category": r["owasp_category"] or r["blocked_reason"] or r["detector"],
    }


def _default_path() -> Path:
    env = os.environ.get("CAJU_EVENTS_DB")
    if env:
        return Path(env)
    candidate = Path("./data/guardrail_events.sqlite")
    try:
        candidate.parent.mkdir(parents=True, exist_ok=True)
        probe = candidate.parent / ".write_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return candidate
    except OSError:
        return Path(tempfile.gettempdir()) / "guardrail_events.sqlite"


event_store = EventStore(_default_path())