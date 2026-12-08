"""SQLite storage for check results and security alerts."""
import os
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL,
    up INTEGER NOT NULL, latency_ms REAL, ts INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT UNIQUE NOT NULL,
    severity TEXT NOT NULL, category TEXT NOT NULL,
    message TEXT NOT NULL, ts INTEGER NOT NULL);
"""


def connect(path=None):
    path = path or os.environ.get("NETMON_DB", "netmon.db")
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def add_alert(conn, fingerprint, severity, category, message):
    """Insert an alert once; duplicates (same fingerprint) are ignored."""
    cur = conn.execute(
        "INSERT OR IGNORE INTO alerts (fingerprint, severity, category, message, ts)"
        " VALUES (?,?,?,?,?)", (fingerprint, severity, category, message, int(time.time())))
    conn.commit()
    return cur.rowcount == 1
