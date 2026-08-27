"""
database.py — SQLite data layer.

Every query in this file uses parameterized placeholders (`?`) rather than
string formatting/concatenation. This is what actually prevents SQL
injection — user input is always passed as a bound parameter, never
interpolated into the SQL text, so it can never be interpreted as SQL
syntax no matter what characters it contains.
"""

import sqlite3
from datetime import datetime, timedelta, timezone

DB_PATH = "secure_login.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    totp_secret TEXT,
    totp_enabled INTEGER NOT NULL DEFAULT 0,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    created_at TEXT NOT NULL
);
"""


def get_db():
    """New connection per call — fine for this small demo app. In a real
    deployment, use Flask's `g` object to reuse one connection per request."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    conn = get_db()
    conn.executescript(SCHEMA)
    conn.commit()
    conn.close()


def get_user_by_email(email):
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM users WHERE email = ?", (email,)
    ).fetchone()
    conn.close()
    return row


def get_user_by_id(user_id):
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    conn.close()
    return row


def create_user(email, password_hash):
    conn = get_db()
    conn.execute(
        "INSERT INTO users (email, password_hash, created_at) VALUES (?, ?, ?)",
        (email, password_hash, datetime.now(timezone.utc).isoformat()),
    )
    conn.commit()
    conn.close()


def set_totp_secret(user_id, secret):
    conn = get_db()
    conn.execute(
        "UPDATE users SET totp_secret = ? WHERE id = ?", (secret, user_id)
    )
    conn.commit()
    conn.close()


def enable_totp(user_id):
    conn = get_db()
    conn.execute(
        "UPDATE users SET totp_enabled = 1 WHERE id = ?", (user_id,)
    )
    conn.commit()
    conn.close()


def disable_totp(user_id):
    conn = get_db()
    conn.execute(
        "UPDATE users SET totp_enabled = 0, totp_secret = NULL WHERE id = ?",
        (user_id,),
    )
    conn.commit()
    conn.close()


def record_failed_login(email, max_attempts=5, lockout_minutes=15):
    """Increments the failed-attempt counter and locks the account
    temporarily once the threshold is hit. Returns True if now locked."""
    conn = get_db()
    row = conn.execute(
        "SELECT failed_attempts FROM users WHERE email = ?", (email,)
    ).fetchone()
    if row is None:
        conn.close()
        return False

    attempts = row["failed_attempts"] + 1
    locked_until = None
    now_locked = False
    if attempts >= max_attempts:
        locked_until = (
            datetime.now(timezone.utc) + timedelta(minutes=lockout_minutes)
        ).isoformat()
        now_locked = True

    conn.execute(
        "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE email = ?",
        (attempts, locked_until, email),
    )
    conn.commit()
    conn.close()
    return now_locked


def reset_failed_attempts(email):
    conn = get_db()
    conn.execute(
        "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE email = ?",
        (email,),
    )
    conn.commit()
    conn.close()


def is_locked(user_row):
    if not user_row["locked_until"]:
        return False
    locked_until = datetime.fromisoformat(user_row["locked_until"])
    if locked_until.tzinfo is None:
        locked_until = locked_until.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) < locked_until
