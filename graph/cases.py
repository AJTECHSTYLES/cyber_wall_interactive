"""Offline case correlation. Only a reviewer-selected payment ID, wallet or hash is eligible."""
import hashlib
import hmac
import sqlite3
from datetime import datetime, timezone
from secrets import token_hex
from uuid import uuid4

from parsing.message import identifiers

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings(secret TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reports(id TEXT PRIMARY KEY, source TEXT NOT NULL, evidence TEXT NOT NULL, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS links(report TEXT REFERENCES reports(id) ON DELETE CASCADE, kind TEXT, token TEXT, PRIMARY KEY(report,kind,token));
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL, created TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'append only'); END;
"""


def open_cases(path):
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(SCHEMA)
    with conn:
        conn.execute("INSERT INTO settings SELECT ? WHERE NOT EXISTS (SELECT 1 FROM settings)",(token_hex(32),))
    return conn


def add_case(conn, message, kind, indicator, source, consent):
    if not consent or not source.strip():
        raise ValueError("Obtain consent and supply a distinct verified source reference.")
    if kind not in ("upi","wallet","sha256") or indicator not in identifiers(message).get(kind, []):
        raise ValueError("Select a payment identifier or hash present in the evidence.")
    secret = bytes.fromhex(conn.execute("SELECT secret FROM settings").fetchone()[0])
    def digest(value):
        return hmac.new(secret,value.encode(),hashlib.sha256).hexdigest()
    report = uuid4().hex
    with conn:
        conn.execute("INSERT INTO reports VALUES(?,?,?,?)",(report,digest(source.strip()),digest(message),datetime.now(timezone.utc).isoformat()))
        conn.execute("INSERT INTO links VALUES(?,?,?)",(report,kind,digest(kind+":"+indicator)))
    return report


def candidates(conn):
    return conn.execute("""SELECT kind,token,COUNT(DISTINCT source),COUNT(DISTINCT evidence),
        MIN(created),MAX(created) FROM links JOIN reports ON reports.id=links.report GROUP BY kind,token
        HAVING COUNT(DISTINCT source)>=3 AND COUNT(DISTINCT evidence)>=3""").fetchall()
