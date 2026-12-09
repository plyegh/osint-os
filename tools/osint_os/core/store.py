"""Per-case SQLite store (WAL, foreign keys, secure_delete) with the entities.md merge rule.

Only osint_os.core / osint_os.api touch the database. All methods are thread-safe (one
connection guarded by a lock) because the Studio backend may call in from worker threads.
"""
from __future__ import annotations

import contextlib
import json
import secrets
import sqlite3
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from . import audit
from .entities import Entity, Evidence, Relation
from .fsutil import private_umask
from .schema import migrate

_JSON_LIMIT = 2_000_000  # bytes per JSON column
PENDING_APPROVAL_TTL = 24 * 3600  # a pending approval older than this can no longer be approved


def _dumps(obj: Any) -> str:
    s = json.dumps(obj, ensure_ascii=False, sort_keys=True, default=str)
    if len(s) > _JSON_LIMIT:
        raise ValueError("value too large for the case store")
    return s


def _union(a: list[Any], b: list[Any]) -> list[Any]:
    out, seen = [], set()
    for item in [*a, *b]:
        key = json.dumps(item, sort_keys=True, default=str)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def merge_attrs(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """Shallow merge: new keys win, lists are unioned (order preserved, de-duplicated)."""
    out = dict(old)
    for k, v in new.items():
        if isinstance(v, list) and isinstance(out.get(k), list):
            out[k] = _union(out[k], v)
        else:
            out[k] = v
    return out


def _entity_row(r: sqlite3.Row) -> dict[str, Any]:
    return {"id": r["id"], "type": r["type"], "value": r["value"],
            "attrs": json.loads(r["attrs_json"]), "sources": json.loads(r["sources_json"]),
            "tags": json.loads(r["tags_json"]), "first_seen": r["first_seen"],
            "last_seen": r["last_seen"], "trust": r["trust"]}


def _relation_row(r: sqlite3.Row) -> dict[str, Any]:
    return {"id": r["id"], "src": r["src"], "dst": r["dst"], "kind": r["kind"],
            "source": r["source"], "attrs": json.loads(r["attrs_json"]), "ts": r["ts"]}


class Store:
    def __init__(self, db_path: Path) -> None:
        self.path = db_path
        self._lock = threading.RLock()
        with private_umask():
            conn = sqlite3.connect(db_path, isolation_level=None, check_same_thread=False,
                                   timeout=10.0)
        db_path.chmod(0o600)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA secure_delete=ON")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA trusted_schema=OFF")
        self._conn = conn
        with self._lock:
            migrate(conn)

    # ------------------------------------------------------------------ plumbing
    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextlib.contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            self._conn.execute("COMMIT")

    def _q(self, sql: str, args: tuple[Any, ...] | dict[str, Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, args).fetchall()

    def backup(self, dest: Path) -> None:
        with private_umask(), self._lock:
            target = sqlite3.connect(dest)
            try:
                self._conn.backup(target)
            finally:
                target.close()
        dest.chmod(0o600)

    # ------------------------------------------------------------------ entities
    def upsert_entity(self, ent: Entity) -> dict[str, Any]:
        with self.tx() as c:
            return self._upsert_entity(c, ent)

    def _upsert_entity(self, c: sqlite3.Connection, ent: Entity) -> dict[str, Any]:
        eid = ent.id
        row = c.execute("SELECT * FROM entities WHERE id = ?", (eid,)).fetchone()
        if row is None:
            d = ent.to_dict()
        else:
            old = _entity_row(row)
            d = {"id": eid, "type": ent.type, "value": old["value"],
                 "attrs": merge_attrs(old["attrs"], dict(ent.attrs)),
                 "sources": _union(old["sources"], list(ent.sources)),
                 "tags": _union(old["tags"], list(ent.tags)),
                 "first_seen": min(old["first_seen"], ent.first_seen),
                 "last_seen": max(old["last_seen"], ent.last_seen),
                 "trust": "analyst" if "analyst" in (old["trust"], ent.trust) else "untrusted"}
        c.execute(
            "INSERT INTO entities(id, type, value, attrs_json, sources_json, tags_json, first_seen,"
            " last_seen, trust) VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET"
            " attrs_json=excluded.attrs_json, sources_json=excluded.sources_json,"
            " tags_json=excluded.tags_json, first_seen=excluded.first_seen,"
            " last_seen=excluded.last_seen, trust=excluded.trust",
            (eid, d["type"], d["value"], _dumps(d["attrs"]), _dumps(d["sources"]),
             _dumps(d["tags"]), d["first_seen"], d["last_seen"], d["trust"]))
        return d

    def get_entity(self, entity_id: str) -> dict[str, Any] | None:
        rows = self._q("SELECT * FROM entities WHERE id = ?", (entity_id,))
        return _entity_row(rows[0]) if rows else None

    def list_entities(self, *, type: str | None = None, q: str | None = None,
                      limit: int = 1000) -> list[dict[str, Any]]:
        sql, args = "SELECT * FROM entities WHERE 1=1", []
        if type:
            sql += " AND type = ?"
            args.append(type)
        if q:
            esc = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            sql += " AND value LIKE ? ESCAPE '\\'"
            args.append(f"%{esc}%")
        sql += " ORDER BY type, value LIMIT ?"
        args.append(max(0, min(int(limit), 1_000_000)))
        return [_entity_row(r) for r in self._q(sql, tuple(args))]

    def count(self, table: str) -> int:
        if table not in {"entities", "relations", "evidence", "runs", "notes", "approvals", "audit"}:
            raise ValueError(table)
        return int(self._q(f"SELECT COUNT(*) FROM {table}")[0][0])  # nosec B608 - allowlisted name

    # ------------------------------------------------------------------ relations
    def upsert_relation(self, rel: Relation) -> dict[str, Any]:
        with self.tx() as c:
            row = c.execute("SELECT * FROM relations WHERE src=? AND kind=? AND dst=?",
                            (rel.src, rel.kind, rel.dst)).fetchone()
            d = rel.to_dict()
            if row is not None:
                old = _relation_row(row)
                d.update(source=old["source"] or rel.source,
                         attrs=merge_attrs(old["attrs"], dict(rel.attrs)), ts=max(old["ts"], rel.ts))
            c.execute(
                "INSERT INTO relations(id, src, dst, kind, source, attrs_json, ts)"
                " VALUES (?,?,?,?,?,?,?) ON CONFLICT(src, kind, dst) DO UPDATE SET"
                " source=excluded.source, attrs_json=excluded.attrs_json, ts=excluded.ts",
                (d["id"], d["src"], d["dst"], d["kind"], d["source"], _dumps(d["attrs"]), d["ts"]))
            return d

    def relations(self, entity_id: str | None = None) -> list[dict[str, Any]]:
        if entity_id is None:
            rows = self._q("SELECT * FROM relations ORDER BY ts, id")
        else:
            rows = self._q("SELECT * FROM relations WHERE src = ? OR dst = ? ORDER BY ts, id",
                           (entity_id, entity_id))
        return [_relation_row(r) for r in rows]

    # ------------------------------------------------------------------ evidence
    def add_evidence(self, ev: Evidence) -> dict[str, Any]:
        with self.tx() as c:
            c.execute("INSERT OR IGNORE INTO evidence(sha256, module, url, content_type, size,"
                      " retrieved_at, note) VALUES (?,?,?,?,?,?,?)",
                      (ev.sha256, ev.module, ev.url[:4096], ev.content_type[:200], ev.size,
                       ev.retrieved_at, ev.note[:4096]))
            for eid in ev.entity_ids:
                c.execute("INSERT OR IGNORE INTO evidence_links(sha256, entity_id) VALUES (?, ?)",
                          (ev.sha256, eid))
        return self.get_evidence(ev.sha256) or ev.to_dict()

    def get_evidence(self, sha256: str) -> dict[str, Any] | None:
        rows = self._q("SELECT * FROM evidence WHERE sha256 = ?", (sha256,))
        return self._evidence_row(rows[0]) if rows else None

    def _evidence_row(self, r: sqlite3.Row) -> dict[str, Any]:
        links = [x[0] for x in self._q("SELECT entity_id FROM evidence_links WHERE sha256 = ?"
                                       " ORDER BY entity_id", (r["sha256"],))]
        return {"sha256": r["sha256"], "module": r["module"], "url": r["url"],
                "content_type": r["content_type"], "size": r["size"],
                "retrieved_at": r["retrieved_at"], "entity_ids": links, "note": r["note"]}

    def evidence(self, entity_id: str | None = None) -> list[dict[str, Any]]:
        if entity_id is None:
            rows = self._q("SELECT * FROM evidence ORDER BY retrieved_at, sha256")
        else:
            rows = self._q("SELECT e.* FROM evidence e JOIN evidence_links l USING (sha256)"
                           " WHERE l.entity_id = ? ORDER BY e.retrieved_at", (entity_id,))
        return [self._evidence_row(r) for r in rows]

    # ------------------------------------------------------------------ runs / notes
    def start_run(self, run_id: str, actor: str, text: str, entity_id: str, level_max: str,
                  modules: list[str]) -> None:
        with self.tx() as c:
            c.execute("INSERT INTO runs(id, actor, input, entity_id, level_max, modules_json, started)"
                      " VALUES (?,?,?,?,?,?,?)",
                      (run_id, actor, text[:4096], entity_id, level_max, _dumps(modules), time.time()))

    def finish_run(self, run_id: str, status: str, stats: dict[str, Any]) -> None:
        with self.tx() as c:
            c.execute("UPDATE runs SET finished = ?, status = ?, stats_json = ? WHERE id = ?",
                      (time.time(), status, _dumps(stats), run_id))

    def runs(self) -> list[dict[str, Any]]:
        return [{"id": r["id"], "actor": r["actor"], "input": r["input"], "entity_id": r["entity_id"],
                 "level_max": r["level_max"], "modules": json.loads(r["modules_json"]),
                 "started": r["started"], "finished": r["finished"], "status": r["status"],
                 "stats": json.loads(r["stats_json"])}
                for r in self._q("SELECT * FROM runs ORDER BY started")]

    def add_note(self, entity_id: str, text: str, actor: str) -> int:
        with self.tx() as c:
            cur = c.execute("INSERT INTO notes(entity_id, ts, actor, text) VALUES (?,?,?,?)",
                            (entity_id, time.time(), actor, text))
            return int(cur.lastrowid or 0)

    def notes(self, entity_id: str | None = None) -> list[dict[str, Any]]:
        if entity_id:
            return [dict(r) for r in self._q("SELECT * FROM notes WHERE entity_id = ? ORDER BY ts",
                                             (entity_id,))]
        return [dict(r) for r in self._q("SELECT * FROM notes ORDER BY ts")]

    # ------------------------------------------------------------------ settings
    def settings(self) -> dict[str, Any]:
        return {r["key"]: json.loads(r["value_json"]) for r in self._q("SELECT * FROM settings")}

    def set_settings(self, values: dict[str, Any]) -> None:
        with self.tx() as c:
            for k, v in values.items():
                c.execute("INSERT INTO settings(key, value_json) VALUES (?, ?) ON CONFLICT(key)"
                          " DO UPDATE SET value_json = excluded.value_json", (k, _dumps(v)))

    # ------------------------------------------------------------------ approvals
    @staticmethod
    def _approval_row(r: sqlite3.Row) -> dict[str, Any]:
        return {"id": r["id"], "status": r["status"], "actor": r["actor"], "tool": r["tool"],
                "args": json.loads(r["args_json"]), "reason": r["reason"], "created": r["created"],
                "resolved_by": r["resolved_by"], "resolved_at": r["resolved_at"]}

    def create_approval(self, actor: str, tool: str, args: dict[str, Any], reason: str) -> dict[str, Any]:
        aid = "apr-" + secrets.token_hex(8)
        with self.tx() as c:
            c.execute("INSERT INTO approvals(id, status, actor, tool, args_json, reason, created)"
                      " VALUES (?, 'pending', ?, ?, ?, ?, ?)",
                      (aid, actor, tool, _dumps(args), reason[:2000], time.time()))
            audit.append(c, actor, "approval.create", {"id": aid, "tool": tool, "args": args,
                                                       "reason": reason[:2000]})
        return self.get_approval(aid) or {}

    def get_approval(self, approval_id: str) -> dict[str, Any] | None:
        rows = self._q("SELECT * FROM approvals WHERE id = ?", (approval_id,))
        return self._approval_row(rows[0]) if rows else None

    def approvals(self, status: str | None = None) -> list[dict[str, Any]]:
        if status:
            rows = self._q("SELECT * FROM approvals WHERE status = ? ORDER BY created", (status,))
        else:
            rows = self._q("SELECT * FROM approvals ORDER BY created")
        return [self._approval_row(r) for r in rows]

    def resolve_approval(self, approval_id: str, approve: bool, actor: str) -> dict[str, Any]:
        with self.tx() as c:
            row = c.execute("SELECT status FROM approvals WHERE id = ?", (approval_id,)).fetchone()
            if row is None:
                raise LookupError(f"no approval {approval_id!r}")
            if row["status"] != "pending":
                raise ValueError(f"approval {approval_id} is already {row['status']}")
            created = c.execute("SELECT created FROM approvals WHERE id = ?", (approval_id,)).fetchone()[0]
            if approve and time.time() - float(created) > PENDING_APPROVAL_TTL:
                # Stale request (review L-14): never approve out of context; deny it instead.
                c.execute("UPDATE approvals SET status = 'denied', resolved_by = 'system', resolved_at = ?"
                          " WHERE id = ?", (time.time(), approval_id))
                audit.append(c, "system", "approval.resolve", {"id": approval_id, "status": "denied"},
                             "denied: expired")
                expired = True
            else:
                expired = False
            status = "approved" if approve else "denied"
            if not expired:
                c.execute("UPDATE approvals SET status = ?, resolved_by = ?, resolved_at = ? WHERE id = ?",
                          (status, actor, time.time(), approval_id))
                audit.append(c, actor, "approval.resolve", {"id": approval_id, "status": status})
        if expired:
            raise ValueError(f"approval {approval_id} expired (pending for more than "
                             f"{PENDING_APPROVAL_TTL // 3600} h); ask the agent to request it again")
        return self.get_approval(approval_id) or {}

    # ------------------------------------------------------------------ audit
    def audit_append(self, actor: str, action: str, params: dict[str, Any], result: str = "ok") -> None:
        with self.tx() as c:
            audit.append(c, actor, action, params, result)

    def audit_rows(self, limit: int = 500) -> list[dict[str, Any]]:
        rows = self._q("SELECT * FROM audit ORDER BY seq DESC LIMIT ?", (max(0, int(limit)),))
        out = []
        for r in reversed(rows):
            d = dict(r)
            d["params"] = json.loads(d.pop("params_json"))
            out.append(d)
        return out

    def verify_audit(self) -> tuple[bool, str]:
        with self._lock:
            return audit.verify(self._conn)
