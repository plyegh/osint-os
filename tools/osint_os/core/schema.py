"""Case database schema and forward-only migrations."""
from __future__ import annotations

import sqlite3
import time

from .errors import CaseUnavailable

MIGRATIONS: list[str] = [
    # v1 — initial schema
    """
    CREATE TABLE entities (
        id TEXT PRIMARY KEY, type TEXT NOT NULL, value TEXT NOT NULL,
        attrs_json TEXT NOT NULL DEFAULT '{}', sources_json TEXT NOT NULL DEFAULT '[]',
        tags_json TEXT NOT NULL DEFAULT '[]', first_seen REAL NOT NULL, last_seen REAL NOT NULL,
        trust TEXT NOT NULL CHECK (trust IN ('untrusted', 'analyst'))
    );
    CREATE INDEX entities_type ON entities(type);
    CREATE TABLE relations (
        id TEXT PRIMARY KEY,
        src TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
        dst TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
        kind TEXT NOT NULL, source TEXT NOT NULL DEFAULT '',
        attrs_json TEXT NOT NULL DEFAULT '{}', ts REAL NOT NULL,
        UNIQUE (src, kind, dst)
    );
    CREATE INDEX relations_dst ON relations(dst);
    CREATE TABLE evidence (
        sha256 TEXT PRIMARY KEY, module TEXT NOT NULL, url TEXT NOT NULL DEFAULT '',
        content_type TEXT NOT NULL DEFAULT 'application/octet-stream', size INTEGER NOT NULL,
        retrieved_at REAL NOT NULL, note TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE evidence_links (
        sha256 TEXT NOT NULL REFERENCES evidence(sha256) ON DELETE CASCADE,
        entity_id TEXT NOT NULL, PRIMARY KEY (sha256, entity_id)
    );
    CREATE INDEX evidence_links_entity ON evidence_links(entity_id);
    CREATE TABLE runs (
        id TEXT PRIMARY KEY, actor TEXT NOT NULL, input TEXT NOT NULL, entity_id TEXT,
        level_max TEXT NOT NULL, modules_json TEXT NOT NULL DEFAULT '[]', started REAL NOT NULL,
        finished REAL, status TEXT NOT NULL DEFAULT 'running', stats_json TEXT NOT NULL DEFAULT '{}'
    );
    CREATE TABLE notes (
        id INTEGER PRIMARY KEY, entity_id TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
        ts REAL NOT NULL, actor TEXT NOT NULL, text TEXT NOT NULL
    );
    CREATE TABLE approvals (
        id TEXT PRIMARY KEY, status TEXT NOT NULL CHECK (status IN ('pending','approved','denied')),
        actor TEXT NOT NULL, tool TEXT NOT NULL, args_json TEXT NOT NULL, reason TEXT NOT NULL,
        created REAL NOT NULL, resolved_by TEXT, resolved_at REAL
    );
    CREATE TABLE settings (key TEXT PRIMARY KEY, value_json TEXT NOT NULL);
    CREATE TABLE audit (
        seq INTEGER PRIMARY KEY, ts REAL NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
        params_json TEXT NOT NULL, result TEXT NOT NULL, prev_hash TEXT NOT NULL,
        hash TEXT NOT NULL UNIQUE
    );
    CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
        BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
    CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
        BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
    """,
    # v2 - watches (docs/releases/0.6.0.md, E1). ``changes`` has no foreign key: it is the record of
    # what was seen and outlives its watch, whose id is never given out again (AUTOINCREMENT).
    """
    CREATE TABLE watches (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        entity_id TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
        modules_json TEXT NOT NULL, every TEXT NOT NULL CHECK (every IN ('manual', 'daily', 'weekly')),
        created REAL NOT NULL, last_run REAL, last_run_id TEXT,
        not_checked_json TEXT NOT NULL DEFAULT '[]', seen INTEGER NOT NULL DEFAULT 0,
        checks INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE watch_modules (
        watch_id INTEGER NOT NULL REFERENCES watches(id) ON DELETE CASCADE, module TEXT NOT NULL,
        holes_json TEXT NOT NULL DEFAULT '[]', empty INTEGER NOT NULL DEFAULT 0,
        returned INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (watch_id, module)
    );
    CREATE TABLE watch_items (
        watch_id INTEGER NOT NULL, module TEXT NOT NULL, item TEXT NOT NULL, attrs_json TEXT NOT NULL,
        missed INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (watch_id, module, item),
        FOREIGN KEY (watch_id, module) REFERENCES watch_modules(watch_id, module) ON DELETE CASCADE
    );
    CREATE TABLE changes (
        id INTEGER PRIMARY KEY AUTOINCREMENT, watch_id INTEGER NOT NULL, entity_id TEXT NOT NULL,
        run_id TEXT NOT NULL, ts REAL NOT NULL, module TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('added', 'removed', 'changed')), subject TEXT NOT NULL,
        attr TEXT NOT NULL DEFAULT '', old_json TEXT NOT NULL DEFAULT 'null',
        new_json TEXT NOT NULL DEFAULT 'null'
    );
    CREATE INDEX changes_watch ON changes(watch_id, id);
    """,
]


def migrate(conn: sqlite3.Connection) -> int:
    """Apply pending migrations; returns the schema version. Connection must be autocommit.

    The version is read again under the write lock: another connection may have migrated the same
    new database in the meantime."""
    if schema_version(conn) < len(MIGRATIONS):
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations "
                         "(version INTEGER PRIMARY KEY, applied_at REAL NOT NULL)")
            for version in range(schema_version(conn) + 1, len(MIGRATIONS) + 1):
                for stmt in _split(MIGRATIONS[version - 1]):
                    conn.execute(stmt)
                conn.execute("INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)",
                             (version, time.time()))
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:     # SQLite rolls back by itself when the disk is full
                conn.execute("ROLLBACK")
            raise
    return check_version(conn)


def check_version(conn: sqlite3.Connection) -> int:
    current = schema_version(conn)
    if current > len(MIGRATIONS):
        raise CaseUnavailable(f"case database schema v{current} is newer than this engine")
    if current < len(MIGRATIONS):
        raise CaseUnavailable("this case was made by an older version and can only be read here; open it "
                              "once where it can be changed")
    return current


def schema_version(conn: sqlite3.Connection) -> int:
    """0 for a database without our schema."""
    if not conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table'"
                        " AND name = 'schema_migrations'").fetchone():
        return 0
    return int(conn.execute("SELECT COALESCE(MAX(version), 0) FROM schema_migrations").fetchone()[0])


def _split(script: str) -> list[str]:
    """Split a trusted migration script into statements (triggers contain ';' inside BEGIN/END)."""
    out, buf = [], ""
    for line in script.strip().splitlines():
        buf += line + "\n"
        if sqlite3.complete_statement(buf):
            out.append(buf.strip())
            buf = ""
    if buf.strip():
        out.append(buf.strip())
    return out
