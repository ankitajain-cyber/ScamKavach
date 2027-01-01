"""Storage for the case database.

* If DATABASE_URL is set (environment variable or Streamlit secret) and starts with
  postgres:// or postgresql://, cases go to that PostgreSQL database. Use a hosted
  one (Supabase, Neon, or a police-run server) so cases survive app restarts and
  every station can share them.
* Otherwise a local SQLite file, scam_cases.db, is used. On Streamlit Community
  Cloud that file is wiped whenever the app restarts, so it suits demos only.

Queries are written once with "?" placeholders and adapted for each engine.
"""
import os
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

from . import ROOT_DIR

SQLITE_PATH = ROOT_DIR / "scam_cases.db"
_schema_ready = set()
_lock = threading.Lock()

# Details an investigator marked as not suspicious (e.g. a courier's number). They no longer join cases.
_IGNORED = """
        CREATE TABLE IF NOT EXISTS ignored_details (
            indicator_type TEXT NOT NULL, indicator_value TEXT NOT NULL, indicator_preview TEXT,
            reason TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY (indicator_type, indicator_value));"""
# What happened and when. The app only ever adds rows here.
_ACTIVITY = """
        CREATE TABLE IF NOT EXISTS activity_log (
            id {id}, created_at TEXT NOT NULL, station_id TEXT, action TEXT NOT NULL, detail TEXT NOT NULL);"""
_SCHEMA = {
    "sqlite": """
        CREATE TABLE IF NOT EXISTS cases (
            case_id TEXT PRIMARY KEY, created_at TEXT NOT NULL, station_id TEXT,
            scam_type TEXT, risk_level TEXT, script_hash TEXT, evidence_sha256 TEXT, metadata_json TEXT);
        CREATE TABLE IF NOT EXISTS indicators (
            id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT NOT NULL REFERENCES cases(case_id),
            indicator_type TEXT NOT NULL, indicator_value TEXT NOT NULL, indicator_preview TEXT);
    """ + _IGNORED + _ACTIVITY.format(id="INTEGER PRIMARY KEY AUTOINCREMENT"),
    "postgres": """
        CREATE TABLE IF NOT EXISTS cases (
            case_id TEXT PRIMARY KEY, created_at TEXT NOT NULL, station_id TEXT,
            scam_type TEXT, risk_level TEXT, script_hash TEXT, evidence_sha256 TEXT, metadata_json TEXT);
        CREATE TABLE IF NOT EXISTS indicators (
            id BIGSERIAL PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
            indicator_type TEXT NOT NULL, indicator_value TEXT NOT NULL, indicator_preview TEXT);
    """ + _IGNORED + _ACTIVITY.format(id="BIGSERIAL PRIMARY KEY"),
}
_INDEXES = [
    "CREATE INDEX IF NOT EXISTS idx_cases_script_hash ON cases (script_hash)",
    "CREATE INDEX IF NOT EXISTS idx_cases_created ON cases (created_at)",
    # last, so tables are locked in the same order as when a case is saved
    "CREATE INDEX IF NOT EXISTS idx_indicator_lookup ON indicators (indicator_type, indicator_value)",
]


def _setting(name, default=None):
    val = os.getenv(name)
    if val:
        return val
    try:
        import streamlit as st
        return st.secrets.get(name, default)
    except Exception:
        return default


def database_url():
    return _setting("DATABASE_URL", "") or ""


def engine():
    return "postgres" if database_url().startswith(("postgres://", "postgresql://")) else "sqlite"


def describe():
    """Short, secret-free description for the admin view."""
    if engine() == "postgres":
        url = database_url()
        host = url.split("@")[-1].split("/")[0].split("?")[0] if "@" in url else "configured"
        return f"PostgreSQL at {host} (permanent)"
    return "local SQLite file (temporary on Streamlit Cloud)"


class _Conn:
    def __init__(self, kind, raw):
        self.kind, self.raw = kind, raw

    def _sql(self, sql):
        return sql.replace("?", "%s") if self.kind == "postgres" else sql

    def query(self, sql, params=()):
        cur = self.raw.execute(self._sql(sql), params)
        if cur.description is None:
            return []
        if self.kind == "postgres":
            cols = [c.name for c in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]
        return [dict(r) for r in cur.fetchall()]

    def execute(self, sql, params=()):
        """Run a statement and return how many rows it changed."""
        return self.raw.execute(self._sql(sql), params).rowcount

    def executemany(self, sql, rows):
        if not rows:
            return
        if self.kind == "postgres":
            with self.raw.cursor() as cur:
                cur.executemany(self._sql(sql), rows)
        else:
            self.raw.executemany(sql, rows)


def _ensure_schema(conn: _Conn, key):
    if key in _schema_ready:
        return
    with _lock:
        if key in _schema_ready:
            return
        if conn.kind == "postgres":
            # Creating indexes locks the tables, which can deadlock with a unit that is saving. So do it only
            # when needed, one unit at a time. activity_log is the newest table: if it exists, so does the rest
            # (all of this is one transaction). Check for the newest table or column here when adding one.
            ready = "SELECT to_regclass('activity_log') IS NOT NULL AS ok"
            if not conn.query(ready)[0]["ok"]:
                conn.execute("SELECT pg_advisory_xact_lock(727001)")
            if conn.query(ready)[0]["ok"]:
                conn.raw.commit()
                _schema_ready.add(key)
                return
        for stmt in [s for s in _SCHEMA[conn.kind].split(";") if s.strip()] + _INDEXES:
            conn.execute(stmt)
        # upgrade databases created by older versions of the app
        cols = ({r["name"] for r in conn.query("PRAGMA table_info(cases)")} if conn.kind == "sqlite" else
                {r["column_name"] for r in conn.query(
                    "SELECT column_name FROM information_schema.columns WHERE table_name = 'cases'")})
        if "station_id" not in cols:
            conn.execute("ALTER TABLE cases ADD COLUMN station_id TEXT")
        icols = ({r["name"] for r in conn.query("PRAGMA table_info(indicators)")} if conn.kind == "sqlite" else
                 {r["column_name"] for r in conn.query(
                     "SELECT column_name FROM information_schema.columns WHERE table_name = 'indicators'")})
        if "indicator_preview" not in icols:
            conn.execute("ALTER TABLE indicators ADD COLUMN indicator_preview TEXT")
        conn.raw.commit()
        _schema_ready.add(key)


@contextmanager
def connect(sqlite_path: Path = SQLITE_PATH):
    """Open a connection, create tables if needed, commit on success, roll back on error."""
    if engine() == "postgres":
        import psycopg
        raw = psycopg.connect(database_url(), connect_timeout=10, autocommit=False)
        conn, key = _Conn("postgres", raw), "postgres"
    else:
        raw = sqlite3.connect(sqlite_path, timeout=10)
        raw.row_factory = sqlite3.Row
        conn, key = _Conn("sqlite", raw), f"sqlite:{sqlite_path}"
    try:
        _ensure_schema(conn, key)
        yield conn
        raw.commit()
    except Exception:
        raw.rollback()
        raise
    finally:
        raw.close()
