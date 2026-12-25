"""Per-case SQLite store (WAL, foreign keys, secure_delete) with the entities.md merge rule.

Only osint_os.core / osint_os.api touch the database. All methods are thread-safe (one
connection guarded by a lock) because the Studio backend may call in from worker threads.
"""
from __future__ import annotations

import contextlib
import json
import os
import secrets
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from . import audit
from .entities import Entity, Evidence, Relation
from .errors import CaseDamaged
from .fsutil import boot_and_start, pid_namespace, private_umask, process_alive
from .schema import migrate, schema_version

_JSON_LIMIT = 2_000_000  # bytes per JSON column
PENDING_APPROVAL_TTL = 24 * 3600  # a pending approval older than this can no longer be approved


def _dumps(obj: Any) -> str:
    s = json.dumps(obj, ensure_ascii=False, sort_keys=True, default=str)
    if len(s) > _JSON_LIMIT:
        raise ValueError("value too large for the case store")
    return s


#: Attributes that say where a result comes from. ``from_sender``: names of the attributes that came with an
#: imported case and that no module of this computer has given since. ``checked_here``: False while no module
#: at all has given one; also inside each result of ``PARTS`` until the module that makes it has run.
FROM_SENDER, CHECKED_HERE = "from_sender", "checked_here"
PARTS = ("c2pa", "codes")
FILE_FACTS = frozenset({"path", "sha256", "size", "source_url"})        # known without any check
#: Before the note of evidence, and the author of a note, that came with an archive. Nothing here writes it.
IMPORTED = "imported:"


def from_sender(attrs: dict[str, Any]) -> frozenset[str]:
    names = attrs.get(FROM_SENDER)
    return frozenset(x for x in names if isinstance(x, str)) if isinstance(names, list) else frozenset()


def _made_here(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """``old`` without what is now known from this computer: it is replaced, not merged."""
    theirs = from_sender(old)
    if not theirs or not new:
        return old
    out = {k: v for k, v in old.items() if k not in theirs or k not in new}
    if left := sorted(theirs - new.keys()):
        out[FROM_SENDER] = left
    else:
        out.pop(FROM_SENDER)
    if not left or new.keys() - FILE_FACTS:
        out.pop(CHECKED_HERE, None)
    return out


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


def _each(rows: list[sqlite3.Row]) -> Iterator[sqlite3.Row]:
    """The rows in their order, each one freed when the next is asked for: a whole case would otherwise be in
    memory twice, as text and as what is read from it."""
    rows.reverse()
    while rows:
        yield rows.pop()


def _entity_row(r: sqlite3.Row) -> dict[str, Any]:
    return {"id": r["id"], "type": r["type"], "value": r["value"],
            "attrs": json.loads(r["attrs_json"]), "sources": json.loads(r["sources_json"]),
            "tags": json.loads(r["tags_json"]), "first_seen": r["first_seen"],
            "last_seen": r["last_seen"], "trust": r["trust"]}


def _relation_row(r: sqlite3.Row) -> dict[str, Any]:
    return {"id": r["id"], "src": r["src"], "dst": r["dst"], "kind": r["kind"],
            "source": r["source"], "attrs": json.loads(r["attrs_json"]), "ts": r["ts"]}


BUSY_TIMEOUT = 10.0


def _when_unlocked(fn: Callable[[], Any]) -> Any:
    """SQLite does not wait for the lock when the journal mode changes (first open of a case)."""
    end = time.monotonic() + BUSY_TIMEOUT
    while True:
        try:
            return fn()
        except sqlite3.OperationalError as e:
            if "locked" not in str(e) or time.monotonic() > end:
                raise
            time.sleep(0.02)


class Store:
    def __init__(self, db_path: Path, *, must_exist: bool = False) -> None:
        """``must_exist``: open an existing case. A missing file or one without our schema is an
        error then, never silently replaced by an empty database."""
        self.path = db_path
        self._lock = threading.RLock()
        with private_umask():
            conn = sqlite3.connect(f"{db_path.absolute().as_uri()}?mode={'rw' if must_exist else 'rwc'}",
                                   uri=True, isolation_level=None, check_same_thread=False,
                                   timeout=BUSY_TIMEOUT)
        try:
            db_path.chmod(0o600)
            conn.row_factory = sqlite3.Row
            if must_exist and _when_unlocked(lambda: schema_version(conn)) == 0:
                raise CaseDamaged(f"{db_path} has no case data in it (emptied or replaced)")
            _when_unlocked(lambda: conn.execute("PRAGMA journal_mode=WAL").fetchone())
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA secure_delete=ON")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA trusted_schema=OFF")
            migrate(conn)
        except BaseException as e:
            conn.close()
            if isinstance(e, sqlite3.DatabaseError) and not isinstance(e, sqlite3.OperationalError):
                raise CaseDamaged(f"{db_path} is damaged: {e}") from e
            raise
        self._conn = conn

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

    def seed_entity(self, ent: Entity) -> dict[str, Any]:
        """Store the input of a run. Two files with the same name are two entities: when the name
        is taken by other content, the value becomes ``name (sha256:<first 8 hex>)`` (contract C3).
        Typing something in does not mean that a source shows it: ``last_seen`` of a known item stays."""
        with self.tx() as c:
            sha = ent.attrs.get("sha256")
            if ent.type in ("file", "image") and sha:
                name = ent.value
                for cut in (0, 8, 64):
                    ent.value = f"{name} (sha256:{sha[:cut]})" if cut else name
                    row = c.execute("SELECT attrs_json, last_seen FROM entities WHERE id = ?",
                                    (ent.id,)).fetchone()
                    if row is None or self._same_file(json.loads(row["attrs_json"]), ent.attrs,
                                                      row["last_seen"]):
                        break
            else:
                known = c.execute("SELECT last_seen FROM entities WHERE id = ?", (ent.id,)).fetchone()
                if known is not None:
                    ent.last_seen = known["last_seen"]
            return self._upsert_entity(c, ent)

    @staticmethod
    def _same_file(old: dict[str, Any], new: dict[str, Any], seen: float) -> bool:
        if old.get("sha256"):
            return bool(old["sha256"] == new["sha256"])
        # cases of 0.3.0 without the hashes module: the same path is the same file, unless something
        # was written there since
        if not old.get("path"):
            return True
        try:
            return bool(old["path"] == new.get("path") and os.stat(old["path"]).st_ctime <= seen)
        except OSError:
            return False

    def _upsert_entity(self, c: sqlite3.Connection, ent: Entity) -> dict[str, Any]:
        eid = ent.id
        row = c.execute("SELECT * FROM entities WHERE id = ?", (eid,)).fetchone()
        if row is None:
            d = ent.to_dict()
        else:
            old = _entity_row(row)
            d = {"id": eid, "type": ent.type, "value": old["value"],
                 "attrs": merge_attrs(_made_here(old["attrs"], ent.attrs), dict(ent.attrs)),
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
        return [_entity_row(r) for r in _each(self._q(sql, tuple(args)))]

    def known_values(self, types: tuple[str, ...]) -> list[tuple[str, str]]:
        """(type, value) of the entities of these types, the oldest first."""
        marks = ",".join("?" * len(types))
        return [(r[0], r[1]) for r in self._q(
            f"SELECT type, value FROM entities WHERE type IN ({marks}) ORDER BY first_seen, id",  # nosec B608
            types)]

    def count(self, table: str) -> int:
        if table not in {"entities", "relations", "evidence", "runs", "notes", "approvals", "audit",
                         "watches", "changes"}:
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
                old["attrs"].pop(CHECKED_HERE, None)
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
        return [_relation_row(r) for r in _each(rows)]

    def graph_rows(self) -> tuple[list[tuple[str, str, str, str]], list[tuple[str, str, str, str, str]]]:
        """(id, value, type, trust) of every entity and (id, src, dst, kind, role) of every relation, in the
        order of the other lists. Without the attributes: reading those takes most of the time."""
        nodes = [tuple(r) for r in self._q("SELECT id, value, type, trust FROM entities"
                                           " ORDER BY type, value")]
        edges = []
        for i, src, dst, kind, attrs in self._q("SELECT id, src, dst, kind, attrs_json FROM relations"
                                                " ORDER BY ts, id"):
            role = json.loads(attrs).get("role") if '"role"' in attrs else None
            edges.append((i, src, dst, kind, str(role)[:200] if role else ""))
        return nodes, edges

    # ------------------------------------------------------------------ evidence
    def add_evidence(self, ev: Evidence) -> dict[str, Any]:
        """What a sender had saved, and is now made here too, belongs to us: the old links go, for only the
        sender says that the items behind them have to do with it."""
        note = ev.note.removeprefix(IMPORTED)[:4096]
        with self.tx() as c:
            c.execute("DELETE FROM evidence WHERE sha256 = ? AND substr(note, 1, ?) = ?",
                      (ev.sha256, len(IMPORTED), IMPORTED))         # its links go with it
            c.execute("INSERT OR IGNORE INTO evidence(sha256, module, url, content_type, size,"
                      " retrieved_at, note) VALUES (?,?,?,?,?,?,?)",
                      (ev.sha256, ev.module, ev.url[:4096], ev.content_type[:200], ev.size,
                       ev.retrieved_at, note))
            for eid in ev.entity_ids:
                c.execute("INSERT OR IGNORE INTO evidence_links(sha256, entity_id) VALUES (?, ?)",
                          (ev.sha256, eid))
        return self.get_evidence(ev.sha256) or ev.to_dict()

    def get_evidence(self, sha256: str) -> dict[str, Any] | None:
        rows = self._q("SELECT * FROM evidence WHERE sha256 = ?", (sha256,))
        return self._evidence_row(rows[0]) if rows else None

    def _evidence_row(self, r: sqlite3.Row, links: list[str] | None = None) -> dict[str, Any]:
        if links is None:
            links = [x[0] for x in self._q("SELECT entity_id FROM evidence_links WHERE sha256 = ?"
                                           " ORDER BY entity_id", (r["sha256"],))]
        return {"sha256": r["sha256"], "module": r["module"], "url": r["url"],
                "content_type": r["content_type"], "size": r["size"],
                "retrieved_at": r["retrieved_at"], "entity_ids": links, "note": r["note"]}

    def evidence(self, entity_id: str | None = None) -> list[dict[str, Any]]:
        if entity_id is None:
            links: dict[str, list[str]] = {}
            for sha, eid in self._q("SELECT sha256, entity_id FROM evidence_links"
                                    " ORDER BY sha256, entity_id"):
                links.setdefault(sha, []).append(eid)
            return [self._evidence_row(r, links.get(r["sha256"], []))
                    for r in self._q("SELECT * FROM evidence ORDER BY retrieved_at, sha256")]
        rows = self._q("SELECT e.* FROM evidence e JOIN evidence_links l USING (sha256)"
                       " WHERE l.entity_id = ? ORDER BY e.retrieved_at", (entity_id,))
        return [self._evidence_row(r) for r in rows]

    def first_seen(self) -> dict[str, float]:
        """entity id -> when it was added."""
        return dict(self._q("SELECT id, first_seen FROM entities"))      # type: ignore[arg-type]

    def picture_hashes(self) -> dict[str, str]:
        """entity id -> ``dhash`` of the pictures of this case (contract M4)."""
        return {eid: h for eid, h in self._q("SELECT id, json_extract(attrs_json, '$.dhash') FROM entities"
                                             " WHERE type IN ('image', 'file')") if isinstance(h, str)}

    # ------------------------------------------------------------------ runs / notes
    def start_run(self, run_id: str, actor: str, text: str, entity_id: str, level_max: str,
                  modules: list[str]) -> None:
        with self.tx() as c:
            boot, start = boot_and_start()
            owner = {"owner": {"pid": os.getpid(), "start": start, "boot": boot, "pidns": pid_namespace()}}
            c.execute("INSERT INTO runs(id, actor, input, entity_id, level_max, modules_json, started,"
                      " stats_json) VALUES (?,?,?,?,?,?,?,?)",
                      (run_id, actor, text[:4096], entity_id, level_max, _dumps(modules), time.time(),
                       _dumps(owner)))

    def mark_interrupted(self) -> int:
        """Runs still "running" whose process is gone (killed, power cut) become ``interrupted``.
        Their end is the time of their last audit entry: when it really stopped is not known."""
        boot, ns = boot_and_start()[0], pid_namespace()
        dead = []
        for r in self._q("SELECT id, started, stats_json FROM runs WHERE status = 'running'"):
            o = json.loads(r["stats_json"]).get("owner")
            if o and (o.get("boot") != boot or o.get("pidns", ns) == ns):
                alive = o.get("boot") == boot and process_alive(int(o["pid"]), int(o["start"]))
            else:       # started in a container whose processes we cannot see, or by 0.3.0, which did
                        # not write down who runs it
                alive = time.time() - r["started"] < 86400
            if not alive:
                dead.append((r["id"], r["started"]))
        if not dead:
            return 0
        with self.tx() as c:
            for run_id, started in dead:
                last = c.execute("SELECT MAX(ts) FROM audit WHERE instr(params_json, ?)",
                                 (run_id,)).fetchone()[0]
                if c.execute("UPDATE runs SET status = 'interrupted', finished = ?, stats_json = '{}'"
                             " WHERE id = ? AND status = 'running'", (last or started, run_id)).rowcount:
                    audit.append(c, "system", "run.interrupted", {"run_id": run_id}, "interrupted")
        return len(dead)

    def finish_run(self, run_id: str, status: str, stats: dict[str, Any]) -> None:
        with self.tx() as c:
            c.execute("UPDATE runs SET finished = ?, status = ?, stats_json = ? WHERE id = ?",
                      (time.time(), status, _dumps(stats), run_id))

    def runs(self) -> list[dict[str, Any]]:
        return [{"id": r["id"], "actor": r["actor"], "input": r["input"], "entity_id": r["entity_id"],
                 "level_max": r["level_max"], "modules": json.loads(r["modules_json"]),
                 "started": r["started"], "finished": r["finished"], "status": r["status"],
                 "stats": {k: v for k, v in stats.items() if k not in ("owner", "results")},
                 "results": stats.get("results", [])}       # one row per module that ended
                for r in _each(self._q("SELECT * FROM runs ORDER BY started"))
                for stats in (json.loads(r["stats_json"]),)]

    def run_networks(self) -> list[str]:
        """How each run reached the network (direct | tor | proxy), as far as it is known (since 0.7.0)."""
        nets = (json.loads(r[0]).get("net") for r in self._q(
            "SELECT params_json FROM audit WHERE action = 'run.start'"))
        return [n for n in nets if n in ("direct", "tor", "proxy")]

    def failed_modules(self) -> dict[tuple[str, str], dict[str, Any]]:
        """(entity id, module) -> the error of its last run, unless a later run succeeded."""
        entity = {r["id"]: r["entity_id"] for r in self._q("SELECT id, entity_id FROM runs")}
        out: dict[tuple[str, str], dict[str, Any]] = {}
        for r in self._q("SELECT action, params_json FROM audit WHERE action IN"
                         " ('module.error', 'module.finish') ORDER BY seq"):
            p = json.loads(r["params_json"])
            key = (entity.get(p.get("run_id")) or "", str(p.get("module", "")))
            out.pop(key, None)
            if r["action"] == "module.error":
                out[key] = p
        return out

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
