"""
SQLite persistence for ingested events and detection alerts.

Two tables:
  events  — every parsed log line as a NormalizedEvent
  alerts  — every detection rule firing

In a production SOC this is Elasticsearch / OpenSearch / a SIEM data store.
SQLite is plenty for a demo: it handles tens of thousands of events per
second on a laptop and the schema ports directly to Postgres.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Optional

from .models import Alert, NormalizedEvent, Severity

DB_PATH = Path(__file__).parent / "db" / "sentrylog.db"
DB_PATH.parent.mkdir(parents=True, exist_ok=True)


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    with _connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS events (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp     TEXT NOT NULL,
                source        TEXT NOT NULL,
                user          TEXT,
                src_ip        TEXT,
                src_country   TEXT,
                action        TEXT NOT NULL,
                outcome       TEXT NOT NULL,
                host          TEXT,
                target_user   TEXT,
                http_status   INTEGER,
                http_path     TEXT,
                http_method   TEXT,
                user_agent    TEXT,
                process       TEXT,
                raw           TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_events_ip       ON events(src_ip);
            CREATE INDEX IF NOT EXISTS idx_events_user     ON events(user);
            CREATE INDEX IF NOT EXISTS idx_events_action   ON events(action);
            CREATE INDEX IF NOT EXISTS idx_events_ts       ON events(timestamp);

            CREATE TABLE IF NOT EXISTS alerts (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at      TEXT NOT NULL,
                rule_id         TEXT NOT NULL,
                rule_name       TEXT NOT NULL,
                mitre_technique TEXT,
                severity        TEXT NOT NULL,
                title           TEXT NOT NULL,
                description     TEXT NOT NULL,
                src_ip          TEXT,
                user            TEXT,
                event_ids_json  TEXT NOT NULL,
                event_count     INTEGER NOT NULL DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_alerts_rule     ON alerts(rule_id);
            CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
            CREATE INDEX IF NOT EXISTS idx_alerts_created  ON alerts(created_at);
            """
        )


# ---------- events ----------

def insert_event(evt: NormalizedEvent) -> int:
    with _connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO events
                (timestamp, source, user, src_ip, src_country, action, outcome,
                 host, target_user, http_status, http_path, http_method,
                 user_agent, process, raw)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                evt.timestamp.isoformat(),
                evt.source.value,
                evt.user,
                evt.src_ip,
                evt.src_country,
                evt.action,
                evt.outcome.value,
                evt.host,
                evt.target_user,
                evt.http_status,
                evt.http_path,
                evt.http_method,
                evt.user_agent,
                evt.process,
                evt.raw,
            ),
        )
        return cur.lastrowid


def list_events(
    limit: int = 200,
    offset: int = 0,
    source: Optional[str] = None,
    src_ip: Optional[str] = None,
    user: Optional[str] = None,
) -> list[dict]:
    where = []
    params: list = []
    if source:
        where.append("source = ?"); params.append(source)
    if src_ip:
        where.append("src_ip = ?"); params.append(src_ip)
    if user:
        where.append("user = ?"); params.append(user)
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    params += [limit, offset]
    with _connect() as conn:
        rows = conn.execute(
            f"SELECT * FROM events {clause} ORDER BY timestamp DESC LIMIT ? OFFSET ?",
            params,
        ).fetchall()
        return [dict(r) for r in rows]


def get_events_by_ids(ids: list[int]) -> list[dict]:
    if not ids:
        return []
    placeholders = ",".join("?" * len(ids))
    with _connect() as conn:
        rows = conn.execute(
            f"SELECT * FROM events WHERE id IN ({placeholders}) ORDER BY timestamp ASC",
            ids,
        ).fetchall()
        return [dict(r) for r in rows]


def all_events() -> list[NormalizedEvent]:
    """Fetch every event as a NormalizedEvent. Used by the detection engine."""
    with _connect() as conn:
        rows = conn.execute("SELECT * FROM events ORDER BY timestamp ASC").fetchall()
    out = []
    for r in rows:
        evt = NormalizedEvent(
            id=r["id"],
            timestamp=datetime.fromisoformat(r["timestamp"]),
            source=r["source"],
            user=r["user"],
            src_ip=r["src_ip"],
            src_country=r["src_country"],
            action=r["action"],
            outcome=r["outcome"],
            host=r["host"],
            target_user=r["target_user"],
            http_status=r["http_status"],
            http_path=r["http_path"],
            http_method=r["http_method"],
            user_agent=r["user_agent"],
            process=r["process"],
            raw=r["raw"],
        )
        out.append(evt)
    return out


def event_counts_by_source() -> dict[str, int]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT source, COUNT(*) AS n FROM events GROUP BY source"
        ).fetchall()
        return {r["source"]: r["n"] for r in rows}


def top_source_ips(limit: int = 5) -> list[dict]:
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT src_ip, src_country, COUNT(*) AS event_count
              FROM events
             WHERE src_ip IS NOT NULL
             GROUP BY src_ip
             ORDER BY event_count DESC
             LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def truncate_events() -> None:
    with _connect() as conn:
        conn.execute("DELETE FROM events")


# ---------- alerts ----------

def insert_alert(alert: Alert) -> int:
    with _connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO alerts
                (created_at, rule_id, rule_name, mitre_technique, severity,
                 title, description, src_ip, user, event_ids_json, event_count)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                alert.created_at.isoformat(),
                alert.rule_id,
                alert.rule_name,
                alert.mitre_technique,
                alert.severity.value,
                alert.title,
                alert.description,
                alert.src_ip,
                alert.user,
                json.dumps(alert.event_ids),
                alert.event_count,
            ),
        )
        return cur.lastrowid


_SEVERITY_ORDER = {s.value: i for i, s in enumerate(
    [Severity.info, Severity.low, Severity.medium, Severity.high, Severity.critical]
)}


def list_alerts(
    limit: int = 200,
    severity: Optional[str] = None,
    rule_id: Optional[str] = None,
) -> list[dict]:
    where = []
    params: list = []
    if severity:
        where.append("severity = ?"); params.append(severity)
    if rule_id:
        where.append("rule_id = ?"); params.append(rule_id)
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    params.append(limit)
    with _connect() as conn:
        rows = conn.execute(
            f"SELECT * FROM alerts {clause} ORDER BY created_at DESC LIMIT ?",
            params,
        ).fetchall()
    result = []
    for r in rows:
        d = dict(r)
        d["event_ids"] = json.loads(d.pop("event_ids_json"))
        result.append(d)
    # Sort by severity (highest first), then by created_at desc
    result.sort(key=lambda d: (-_SEVERITY_ORDER.get(d["severity"], 0), d["created_at"]), reverse=False)
    # The above sorts ascending by negative severity then by created_at ascending; flip created_at
    result.sort(key=lambda d: (-_SEVERITY_ORDER.get(d["severity"], 0), -datetime.fromisoformat(d["created_at"]).timestamp()))
    return result


def get_alert(alert_id: int) -> Optional[dict]:
    with _connect() as conn:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    if not row:
        return None
    d = dict(row)
    d["event_ids"] = json.loads(d.pop("event_ids_json"))
    return d


def alert_counts_by_severity() -> dict[str, int]:
    counts = {s.value: 0 for s in Severity}
    with _connect() as conn:
        rows = conn.execute(
            "SELECT severity, COUNT(*) AS n FROM alerts GROUP BY severity"
        ).fetchall()
    for r in rows:
        counts[r["severity"]] = r["n"]
    return counts


def alert_counts_by_rule() -> list[dict]:
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT rule_id, rule_name, severity, COUNT(*) AS n
              FROM alerts
             GROUP BY rule_id
             ORDER BY n DESC
            """
        ).fetchall()
        return [dict(r) for r in rows]


def truncate_alerts() -> None:
    with _connect() as conn:
        conn.execute("DELETE FROM alerts")
