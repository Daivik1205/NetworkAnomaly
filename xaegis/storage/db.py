"""SQLite persistence for forensic events and client state.

The database is the single source of truth the dashboard reads from. Writes
happen on the gateway's request path so every statement is kept small and the
connection uses WAL mode for concurrent dashboard reads.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from typing import Any

import config

_LOCK = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    ts               REAL    NOT NULL,
    client_id        TEXT    NOT NULL,
    ip               TEXT,
    method           TEXT,
    endpoint         TEXT,
    raw_path         TEXT,
    user_agent       TEXT,
    attack_type      TEXT,
    threat_score     REAL,
    anomaly_score    REAL,
    confidence       REAL,
    risk_level       TEXT,
    model_scores     TEXT,
    mitigation_action TEXT,
    mitigation_reason TEXT,
    response_code    INTEGER,
    features         TEXT,
    explanation      TEXT,
    payload_snippet  TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_client ON events(client_id);
CREATE INDEX IF NOT EXISTS idx_events_attack ON events(attack_type);

CREATE TABLE IF NOT EXISTS clients (
    client_id     TEXT PRIMARY KEY,
    first_seen    REAL,
    last_seen     REAL,
    request_count INTEGER DEFAULT 0,
    strikes       INTEGER DEFAULT 0,
    block_status  TEXT DEFAULT 'active',   -- active | temp_blocked | permanent
    block_until   REAL DEFAULT 0
);
"""


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(config.DB_PATH, timeout=10, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    return conn


def init_db(reset: bool = False) -> None:
    with _LOCK:
        conn = _connect()
        try:
            if reset:
                conn.executescript("DROP TABLE IF EXISTS events; DROP TABLE IF EXISTS clients;")
            conn.executescript(SCHEMA)
            conn.commit()
        finally:
            conn.close()


def insert_event(row: dict[str, Any]) -> int:
    cols = ", ".join(row.keys())
    placeholders = ", ".join(["?"] * len(row))
    with _LOCK:
        conn = _connect()
        try:
            cur = conn.execute(
                f"INSERT INTO events ({cols}) VALUES ({placeholders})",
                list(row.values()),
            )
            conn.commit()
            return cur.lastrowid
        finally:
            conn.close()


# --------------------------------------------------------------------------- #
# Client state (used by the mitigation engine for repeat-offender tracking)
# --------------------------------------------------------------------------- #
def upsert_client(client_id: str, now: float) -> sqlite3.Row:
    with _LOCK:
        conn = _connect()
        try:
            conn.execute(
                """INSERT INTO clients (client_id, first_seen, last_seen, request_count)
                   VALUES (?, ?, ?, 1)
                   ON CONFLICT(client_id) DO UPDATE SET
                       last_seen = excluded.last_seen,
                       request_count = request_count + 1""",
                (client_id, now, now),
            )
            conn.commit()
            return conn.execute(
                "SELECT * FROM clients WHERE client_id = ?", (client_id,)
            ).fetchone()
        finally:
            conn.close()


def set_client_block(client_id: str, status: str, until: float, add_strike: bool) -> None:
    with _LOCK:
        conn = _connect()
        try:
            if add_strike:
                conn.execute(
                    "UPDATE clients SET block_status=?, block_until=?, strikes=strikes+1 WHERE client_id=?",
                    (status, until, client_id),
                )
            else:
                conn.execute(
                    "UPDATE clients SET block_status=?, block_until=? WHERE client_id=?",
                    (status, until, client_id),
                )
            conn.commit()
        finally:
            conn.close()


def get_client(client_id: str) -> sqlite3.Row | None:
    with _LOCK:
        conn = _connect()
        try:
            return conn.execute(
                "SELECT * FROM clients WHERE client_id = ?", (client_id,)
            ).fetchone()
        finally:
            conn.close()


# --------------------------------------------------------------------------- #
# Read helpers used by the dashboard
# --------------------------------------------------------------------------- #
def fetch_events(limit: int = 500, since: float | None = None) -> list[dict[str, Any]]:
    conn = _connect()
    try:
        if since is not None:
            rows = conn.execute(
                "SELECT * FROM events WHERE ts >= ? ORDER BY id DESC LIMIT ?",
                (since, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def fetch_event(event_id: int) -> dict[str, Any] | None:
    conn = _connect()
    try:
        row = conn.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def latest_explained_event() -> dict[str, Any] | None:
    """Most recent event that carries a stored SHAP explanation."""
    conn = _connect()
    try:
        row = conn.execute(
            "SELECT * FROM events WHERE explanation IS NOT NULL ORDER BY id DESC LIMIT 1"
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def summary_stats() -> dict[str, Any]:
    conn = _connect()
    try:
        total = conn.execute("SELECT COUNT(*) c FROM events").fetchone()["c"]
        if total == 0:
            return {
                "total": 0, "allowed": 0, "blocked": 0, "throttled": 0,
                "monitored": 0, "threats": 0, "avg_threat": 0.0, "active_sessions": 0,
            }
        agg = conn.execute(
            """SELECT
                 SUM(CASE WHEN mitigation_action='ALLOW' THEN 1 ELSE 0 END) allowed,
                 SUM(CASE WHEN mitigation_action IN ('TEMP_BLOCK','PERMANENT_BLOCK') THEN 1 ELSE 0 END) blocked,
                 SUM(CASE WHEN mitigation_action IN ('THROTTLE','AGGRESSIVE_THROTTLE') THEN 1 ELSE 0 END) throttled,
                 SUM(CASE WHEN mitigation_action='MONITOR' THEN 1 ELSE 0 END) monitored,
                 SUM(CASE WHEN attack_type != 'Normal Traffic' THEN 1 ELSE 0 END) threats,
                 AVG(threat_score) avg_threat
               FROM events"""
        ).fetchone()
        active = conn.execute(
            "SELECT COUNT(DISTINCT client_id) c FROM events WHERE ts >= ?",
            (time.time() - config.SESSION_TIMEOUT,),
        ).fetchone()["c"]
        return {
            "total": total,
            "allowed": agg["allowed"] or 0,
            "blocked": agg["blocked"] or 0,
            "throttled": agg["throttled"] or 0,
            "monitored": agg["monitored"] or 0,
            "threats": agg["threats"] or 0,
            "avg_threat": round(agg["avg_threat"] or 0.0, 1),
            "active_sessions": active,
        }
    finally:
        conn.close()


def clear_events() -> None:
    with _LOCK:
        conn = _connect()
        try:
            conn.execute("DELETE FROM events")
            conn.execute("UPDATE clients SET strikes=0, block_status='active', block_until=0")
            conn.commit()
        finally:
            conn.close()


def parse_json_field(value: str | None, default: Any) -> Any:
    if not value:
        return default
    try:
        return json.loads(value)
    except (json.JSONDecodeError, TypeError):
        return default
