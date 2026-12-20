"""Database access (Security Requirement C: SQL Injection Prevention).

Every query in this application uses sqlite3 parameter placeholders (?).
User input is passed separately as bound parameters and is never
concatenated or formatted into SQL text.
"""
import sqlite3

import click
from flask import current_app, g

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    email         TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    role          TEXT    NOT NULL CHECK (role IN ('student', 'admin')),
    created_at    TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS students (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER UNIQUE REFERENCES users(id) ON DELETE SET NULL,
    student_id      TEXT    NOT NULL UNIQUE,
    full_name       TEXT    NOT NULL,
    email           TEXT    NOT NULL UNIQUE,
    phone           TEXT,
    address         TEXT,
    major           TEXT,
    national_id_enc TEXT,              -- AES-256-GCM ciphertext, never plaintext
    created_at      TEXT    NOT NULL DEFAULT (datetime('now')),
    updated_at      TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS grades (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    student_pk  INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    course_code TEXT    NOT NULL,
    course_name TEXT    NOT NULL,
    grade       TEXT    NOT NULL,
    semester    TEXT    NOT NULL,
    UNIQUE (student_pk, course_code, semester)
);
"""


def get_db():
    if "db" not in g:
        conn = sqlite3.connect(current_app.config["DATABASE"], detect_types=sqlite3.PARSE_DECLTYPES)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.db = conn
    return g.db


def close_db(_exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    get_db().executescript(SCHEMA)


def query(sql, params=(), one=False):
    """Run a parameterized SELECT. `params` are bound, never interpolated."""
    cur = get_db().execute(sql, params)
    rows = cur.fetchall()
    cur.close()
    return (rows[0] if rows else None) if one else rows


def execute(sql, params=()):
    """Run a parameterized INSERT/UPDATE/DELETE and commit."""
    conn = get_db()
    cur = conn.execute(sql, params)
    conn.commit()
    return cur.lastrowid


def escape_like(term):
    """Escape LIKE wildcards so a search for '%' matches a literal percent."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@click.command("init-db")
def init_db_command():
    """Create the database tables."""
    init_db()
    click.echo("Database initialised.")


def init_app(app):
    app.teardown_appcontext(close_db)
    app.cli.add_command(init_db_command)
