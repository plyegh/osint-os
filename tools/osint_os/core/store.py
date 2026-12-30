"""Per-case SQLite store (WAL, foreign keys, secure_delete) with the entities.md merge rule.

Only osint_os.core / osint_os.api touch the database. All methods are thread-safe (one
connection guarded by a lock) because the Studio backend may call in from worker threads.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from . import ai_notes, audit
from .entities import Entity, Evidence, Relation
from .errors import CaseDamaged, CaseUnavailable
from .fsutil import boot_and_start, pid_namespace, private_umask, process_alive
from .schema import check_version, migrate, schema_version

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
#: True while an item is known only through something that an AI typed (``Runtime.run(vouched=False)``): such
#: an address may hold case data, so the gateway does not treat it as given by the case (ai/pages.py).
AI_INPUT = "ai_input"
PARTS = ("c2pa", "codes")
FILE_FACTS = frozenset({"path", "sha256", "size", "source_url"})        # known without any check
#: Before the note of evidence, and the author of a note, that came with an archive. Nothing here writes it.
IMPORTED = "imported:"
#: setting: the highest number that a note had when notes were deleted
LAST_NOTE = "last_note"
#: note on the evidence of ``web.page`` (core/webpage.py) for an answer that was no page: not found, blocked
_MISSING = re.compile(r"web\.page: (?:There is no page at this address\. )?HTTP (404|410)(?:, not_found|$)")
_NOT_READ = re.compile(r"web\.page: HTTP [^,]{0,40}, (?!ok\b|frame\b)")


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


def _of_certificate(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """``old`` without its names when ``new`` has all of them (it counted them), or when they came with an
    archive. crt.sh alone gives only some names: those of two answers add up."""
    if "names" not in new:
        return old
    if "san_dns_count" in new:
        old = {k: v for k, v in old.items() if k not in CERTIFICATE}
    return _made_here(old, {**dict.fromkeys(CERTIFICATE), **new})


def _union(a: list[Any], b: list[Any]) -> list[Any]:
    out, seen = [], set()
    for item in [*a, *b]:
        key = json.dumps(item, sort_keys=True, default=str)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


_AS_READ = frozenset({"repos", "languages", "posts", "fields"})
#: A text while one says so, a list of texts when several do: who comes later does not replace the first.
_SEVERAL = frozenset({"claimed_by"})
#: What several sources report of the same two things, each at its own time and in its own way. The relations
#: between profiles are not among them: there, two reports together say more than each (core/backlinks.py).
SIGHTINGS = frozenset({"resolves_to", "subdomain_of", "hosted_on", "belongs_to", "uses_technology",
                       "name_server", "mail_handled_by", "registered_by", "issued_for", "has_email"})
OTHERS = "other_sightings"
_ITSELF = 2
#: what ``via`` says -> the module that reports it, in the infrastructure of a domain
_VIA = {"urlscan": "infra.urlscan", "otx-pdns": "infra.otx_pdns", "ptr": "infra.ptr", "rdap": "infra.rdap",
        "internetdb": "infra.internetdb", "shodan": "infra.shodan_host", "dnsrecon": "infra.dnsrecon",
        "theharvester": "infra.theharvester", "wayback": "infra.wayback", "waymore": "infra.waymore",
        "ripestat": "infra.ripestat", "team-cymru": "infra.asn"}
#: What a source read of a certificate belongs together: names of one and a count of another say nothing.
CERTIFICATE = frozenset({"names", "san_dns_count", "site_count"})


def _listed(v: Any) -> list[Any]:
    return v if isinstance(v, list) else [v]


def merge_attrs(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """Shallow merge: new keys win, lists are unioned (order preserved, de-duplicated). Lists that show an
    account at one time (``_AS_READ``) are replaced: a repository with a new star is no second one."""
    out = dict(old)
    for k, v in new.items():
        if k in _SEVERAL and v and out.get(k):
            both = _union(_listed(out[k]), _listed(v))
            out[k] = both if len(both) > 1 else both[0]
        elif k not in _AS_READ and isinstance(v, list) and isinstance(out.get(k), list):
            out[k] = _union(out[k], v)
        else:
            out[k] = v
    return out


def _currency(attrs: Mapping[str, Any]) -> tuple[int, str]:
    """How well a report says what is so now: a record of the past (it names its date) comes after the word
    of a third party (``via``), and that after what the source itself answered."""
    when = attrs.get("seen") or attrs.get("last_seen")
    return (0, str(when)[:19]) if when else (1 if attrs.get("via") else _ITSELF, "")


def merge_sighting(source: str, old: dict[str, Any], by: str,
                   new: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """(source, attributes) of a relation that ``source`` and now ``by`` report. The attributes belong to one
    source: those of the most current one stand in front, the others below their source in ``OTHERS``. So the
    date of an old scan is never read as the date of what the DNS says today, whoever came first."""
    kept = old.get(OTHERS)              # of an imported case, it can be anything
    others = {k: v for k, v in kept.items() if isinstance(v, dict)} if isinstance(kept, dict) else {}
    old, new = {k: v for k, v in old.items() if k != OTHERS}, {k: v for k, v in new.items() if k != OTHERS}
    source = source or by
    a, b = _currency(old), _currency(new)

    def keep(who: str, said: dict[str, Any]) -> None:
        """What the same source said before gives way unless it is more current."""
        if said:
            others[who] = max(said, others.pop(who, said), key=_currency)
    if a == b and (by == source or a[0] == _ITSELF):
        old = merge_attrs(old, new)         # nothing in them names a time or a third party: they add up
    elif by == source:
        old, less = (new, old) if b > a else (old, new)
        # Before 1.5.0 all reports were one, below the name of the first: this one is somebody else's.
        if (who := _VIA.get(str(less.get("via")), source)) != source or a[0] != b[0]:
            keep(who, less)
    else:
        if by in others:
            new = max(new, others.pop(by), key=_currency)
        if _currency(new) >= _currency(old):
            source, old, by, new = by, new, source, old
        keep(by, new)
    return source, {**old, **({OTHERS: others} if others else {})}


def sender_sightings(attrs: Mapping[str, Any], source: str | None = None) -> dict[str, dict[str, Any]]:
    """``OTHERS`` of a relation that came with an archive, each below ``IMPORTED`` and its source. With
    ``source``: what stood in front is one of them."""
    kept = attrs.get(OTHERS)
    said = sorted(((k, v) for k, v in kept.items() if isinstance(v, dict)),     # the last sender's word wins
                  key=lambda x: not x[0].startswith(IMPORTED)) if isinstance(kept, dict) else []
    if source is not None and (front := {k: v for k, v in attrs.items() if k != OTHERS}):
        said.append((source, front))
    return {IMPORTED + k.removeprefix(IMPORTED): v for k, v in said}


def _first_here(source: str, old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """Attributes of a relation that an archive brought and that is now reported here for the first time: ours
    in front, the sender's below their own names. One check does not make the rest of it true."""
    theirs = sender_sightings(old, source)
    return {**{k: v for k, v in new.items() if k != OTHERS}, **({OTHERS: theirs} if theirs else {})}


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


def is_busy(e: BaseException) -> bool:
    """Another program holds the lock."""
    return isinstance(e, sqlite3.OperationalError) and "locked" in str(e)


def why(e: BaseException) -> str:
    """For the record of a run that ended through an error."""
    return ("another program was writing to the case for too long" if is_busy(e)
            else (str(e) or type(e).__name__)[:300])


_DAMAGED = frozenset({sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB})
_NOT_NOW = {sqlite3.SQLITE_FULL: "the disk is full", sqlite3.SQLITE_IOERR: "the disk is full or has a fault",
            **dict.fromkeys((sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_READONLY, sqlite3.SQLITE_PERM),
                            "no permission, or the folder can only be read")}


@contextlib.contextmanager
def _named(path: Path) -> Iterator[None]:
    """Errors of SQLite that say something about the case as a whole get our names."""
    try:
        yield
    except sqlite3.Error as e:
        code = (getattr(e, "sqlite_errorcode", None) or 0) & 0xFF
        if code in _DAMAGED:
            raise CaseDamaged(f"{path} is damaged: {e}") from e
        if code in _NOT_NOW:
            raise CaseUnavailable(f"the case cannot be opened or changed now: {_NOT_NOW[code]} ({e})") from e
        raise


def _may_write(db_path: Path) -> bool:
    return all(os.access(p, os.W_OK, effective_ids=True) for p in (db_path, db_path.parent))


def _has_log(db_path: Path) -> bool:
    """Is there something in the write-ahead log, or can that not be seen?"""
    try:
        return os.stat(f"{db_path}-wal").st_size > 0
    except FileNotFoundError:
        return False
    except OSError:
        return True


class Store:
    def __init__(self, db_path: Path, *, must_exist: bool = False) -> None:
        """``must_exist``: open an existing case. A missing file or one without our schema is an
        error then, never silently replaced by an empty database. A case that this user cannot change
        (read-only disk, somebody else's) is opened for reading."""
        self.path = db_path
        self._lock = threading.RLock()
        try:
            self._conn = self._connect(db_path, "rw" if must_exist else "rwc", must_exist)
        except CaseUnavailable:
            if not must_exist or _may_write(db_path):
                raise
            try:
                self._conn = self._connect(db_path, "ro", True)
            except CaseUnavailable:
                if _has_log(db_path):       # its newest part could not be read: that must not go unsaid
                    raise
                self._conn = self._connect(db_path, "ro&immutable=1", True)

    @staticmethod
    def _connect(db_path: Path, mode: str, must_exist: bool) -> sqlite3.Connection:
        with _named(db_path):
            with private_umask():
                conn = sqlite3.connect(f"{db_path.absolute().as_uri()}?mode={mode}", uri=True,
                                       isolation_level=None, check_same_thread=False, timeout=BUSY_TIMEOUT)
            try:
                with contextlib.suppress(OSError):          # somebody else's, or a read-only disk
                    db_path.chmod(0o600)
                conn.row_factory = sqlite3.Row
                if must_exist and _when_unlocked(lambda: schema_version(conn)) == 0:
                    raise CaseDamaged(f"{db_path} has no case data in it (emptied or replaced)")
                conn.execute("PRAGMA trusted_schema=OFF")
                if mode.startswith("ro"):
                    check_version(conn)
                    return conn
                _when_unlocked(lambda: conn.execute("PRAGMA journal_mode=WAL").fetchone())
                conn.execute("PRAGMA foreign_keys=ON")
                conn.execute("PRAGMA secure_delete=ON")
                conn.execute("PRAGMA synchronous=NORMAL")
                migrate(conn)
            except BaseException:
                conn.close()
                raise
            return conn

    # ------------------------------------------------------------------ plumbing
    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextlib.contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        """One transaction. Inside another one of the same thread it is a part of that, undone on its own."""
        with self._lock, _named(self.path):
            inner = self._conn.in_transaction
            self._conn.execute("SAVEPOINT part" if inner else "BEGIN IMMEDIATE")
            try:
                yield self._conn
                self._conn.execute("RELEASE part" if inner else "COMMIT")
            except BaseException:
                if self._conn.in_transaction:       # SQLite rolls back by itself when the disk is full
                    with contextlib.suppress(sqlite3.Error):        # what went wrong first is said
                        self._conn.execute("ROLLBACK TO part" if inner else "ROLLBACK")
                        if inner:
                            self._conn.execute("RELEASE part")
                raise

    def _begin_now(self) -> bool:
        """Begin a transaction, with our own lock held, or say at once that somebody else is writing."""
        if not self._lock.acquire(blocking=False):
            return False
        try:
            self._conn.execute("PRAGMA busy_timeout=0")
            try:
                self._conn.execute("BEGIN IMMEDIATE")
            finally:
                self._conn.execute(f"PRAGMA busy_timeout={int(BUSY_TIMEOUT * 1000)}")
        except BaseException as e:
            self._lock.release()
            if is_busy(e):
                return False
            raise
        return True

    async def write[T](self, fn: Callable[..., T], *args: Any) -> T:
        """``fn(*args)`` as one transaction. While another program is writing, the event loop goes on; after
        ``BUSY_TIMEOUT`` it is the usual error. ``fn`` has not begun then."""
        import asyncio  # here: at the top it would cost every command 15 ms at the start

        end = time.monotonic() + BUSY_TIMEOUT
        with _named(self.path):
            while not self._begin_now():
                if time.monotonic() > end:
                    raise sqlite3.OperationalError("database is locked")
                await asyncio.sleep(0.02)
            return self._finish(fn, *args)

    def _finish[T](self, fn: Callable[..., T], *args: Any) -> T:
        """The rest of the transaction that ``_begin_now`` has begun."""
        try:
            out = fn(*args)
            self._conn.execute("COMMIT")
            return out
        except BaseException:
            if self._conn.in_transaction:
                with contextlib.suppress(sqlite3.Error):
                    self._conn.execute("ROLLBACK")
            raise
        finally:
            self._lock.release()

    def _q(self, sql: str, args: tuple[Any, ...] | dict[str, Any] = ()) -> list[sqlite3.Row]:
        with self._lock, _named(self.path):
            return self._conn.execute(sql, args).fetchall()

    def problems(self) -> list[str]:
        """What SQLite finds wrong in the database, at most 20 lines."""
        try:
            bad = [str(r[0]) for r in self._q("PRAGMA integrity_check(20)") if r[0] != "ok"]
            if not bad and (lost := self._q("PRAGMA foreign_key_check")):
                bad = [f"{len(lost)} row(s) belong to something that is not there"]
        except CaseDamaged as e:
            bad = [str(e.__cause__)]
        return [line for text in bad for line in text.splitlines()][:20]

    def backup(self, dest: Path) -> None:
        with private_umask(), self._lock, _named(self.path):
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
            if ent.type == "certificate":
                old["attrs"] = _of_certificate(old["attrs"], ent.attrs)
            d = {"id": eid, "type": ent.type, "value": old["value"],
                 "attrs": merge_attrs(_made_here(old["attrs"], ent.attrs), dict(ent.attrs)),
                 "sources": _union(old["sources"], list(ent.sources)),
                 "tags": _union(old["tags"], list(ent.tags)),
                 "first_seen": min(old["first_seen"], ent.first_seen),
                 "last_seen": max(old["last_seen"], ent.last_seen),
                 "trust": "analyst" if "analyst" in (old["trust"], ent.trust) else "untrusted"}
        if d["attrs"].get(AI_INPUT) is False:
            del d["attrs"][AI_INPUT]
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
                      limit: int = 1000, offset: int = 0) -> list[dict[str, Any]]:
        where, args = self._entity_filter(q, type)
        return [_entity_row(r) for r in _each(self._q(
            f"SELECT * FROM entities{where} ORDER BY type, value, id LIMIT ? OFFSET ?",  # nosec B608
            (*args, *(max(0, min(int(n), 1_000_000)) for n in (limit, offset)))))]

    def newest(self, items: int, relations: int) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
        """At most so many (entities by id, relations): what the investigator entered, then the newest."""
        found = self._q("SELECT * FROM entities ORDER BY trust = 'analyst' DESC, last_seen DESC, id LIMIT ?",
                        (items,))
        links = self._q("SELECT * FROM relations ORDER BY ts DESC, id LIMIT ?", (relations,))
        return {r["id"]: _entity_row(r) for r in _each(found)}, [_relation_row(r) for r in _each(links)]

    def count_entities(self, q: str | None = None, type: str | None = None) -> int:
        """How many ``list_entities`` would give without a limit."""
        where, args = self._entity_filter(q, type)
        return int(self._q(f"SELECT COUNT(*) FROM entities{where}", args)[0][0])  # nosec B608 - own text

    @staticmethod
    def _entity_filter(q: str | None, type: str | None) -> tuple[str, tuple[str, ...]]:
        sql, args = " WHERE 1=1", []
        if type:
            sql += " AND type = ?"
            args.append(type)
        if q:
            esc = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            sql += " AND value LIKE ? ESCAPE '\\'"
            args.append(f"%{esc}%")
        return sql, tuple(args)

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
                source, attrs = old["source"] or rel.source, old["attrs"]
                if rel.kind in SIGHTINGS and old["ts"] <= self._came_at(c):
                    source, attrs = rel.source, _first_here(source, attrs, dict(rel.attrs))
                elif rel.kind in SIGHTINGS:
                    source, attrs = merge_sighting(source, attrs, rel.source, dict(rel.attrs))
                else:
                    attrs = merge_attrs(attrs, dict(rel.attrs))
                d.update(source=source, attrs=attrs, ts=max(old["ts"], rel.ts))
            c.execute(
                "INSERT INTO relations(id, src, dst, kind, source, attrs_json, ts)"
                " VALUES (?,?,?,?,?,?,?) ON CONFLICT(src, kind, dst) DO UPDATE SET"
                " source=excluded.source, attrs_json=excluded.attrs_json, ts=excluded.ts",
                (d["id"], d["src"], d["dst"], d["kind"], d["source"], _dumps(d["attrs"]), d["ts"]))
            return d

    @staticmethod
    def _came_at(c: sqlite3.Connection) -> float:
        """When this case was imported, 0.0 when it was made here. No time in an archive is later."""
        row = c.execute("SELECT json_extract(value_json, '$.at') FROM settings"
                        " WHERE key = 'imported'").fetchone()
        return float(row[0] or 0.0) if row else 0.0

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

    def mark_interrupted(self, *, wait: bool = True) -> int:
        """Runs still "running" whose process is gone (killed, power cut) become ``interrupted``.
        Their end is the time of their last audit entry: when it really stopped is not known.
        Without ``wait`` it is left for the next time when another program is writing."""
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

        def interrupt() -> int:
            with self.tx() as c:
                for run_id, started in dead:
                    last = c.execute("SELECT MAX(ts) FROM audit WHERE instr(params_json, ?)",
                                     (run_id,)).fetchone()[0]
                    if c.execute("UPDATE runs SET status = 'interrupted', finished = ?, stats_json = '{}'"
                                 " WHERE id = ? AND status = 'running'", (last or started, run_id)).rowcount:
                        audit.append(c, "system", "run.interrupted", {"run_id": run_id}, "interrupted")
            return len(dead)

        if not dead or not (wait or self._begin_now()):
            return 0
        return interrupt() if wait else self._finish(interrupt)

    def finish_run(self, run_id: str, status: str, stats: dict[str, Any], at: float | None = None) -> None:
        with self.tx() as c:
            c.execute("UPDATE runs SET finished = ?, status = ?, stats_json = ? WHERE id = ?",
                      (at or time.time(), status, _dumps(stats), run_id))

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

    def came_until(self) -> int:
        """The entry of the audit log with which this case was imported, 0 when it was made here. What comes
        after it happened on this computer, whatever the times in the archive say."""
        if not self.settings().get("imported"):
            return 0
        return int(self._q("SELECT COALESCE(MAX(seq), 0) FROM audit WHERE action = 'case.import'")[0][0])

    def failed_modules(self, after: int = 0) -> dict[tuple[str, str], dict[str, Any]]:
        """(entity id, module) -> the error of its last run, unless a later run succeeded. ``after``: only
        what the audit log says behind this entry. A program that is missing here says nothing about an item
        that the module has read in another way, before or after."""
        entity = {r["id"]: r["entity_id"] for r in self._q("SELECT id, entity_id FROM runs")}
        out: dict[tuple[str, str], dict[str, Any]] = {}
        done: set[tuple[str, str]] = set()
        for r in self._q("SELECT action, params_json FROM audit WHERE action IN"
                         " ('module.error', 'module.finish') AND seq > ? ORDER BY seq", (after,)):
            p = json.loads(r["params_json"])
            key = (entity.get(p.get("run_id")) or "", str(p.get("module", "")))
            out.pop(key, None)
            if r["action"] != "module.error":
                done.add(key)
            elif key not in done or p.get("code") != "not_installed":
                out[key] = p
        return out

    def add_note(self, entity_id: str, text: str, actor: str) -> int:
        with self.tx() as c:
            last = max(c.execute("SELECT COALESCE(MAX(id), 0) FROM notes").fetchone()[0], self._last_note(c))
            c.execute("INSERT INTO notes(id, entity_id, ts, actor, text) VALUES (?,?,?,?,?)",
                      (last + 1, entity_id, time.time(), actor, text))
            return int(last + 1)

    @staticmethod
    def _last_note(c: sqlite3.Connection) -> int:
        row = c.execute("SELECT value_json FROM settings WHERE key = ?", (LAST_NOTE,)).fetchone()
        return int(row[0]) if row else 0

    def keep_note_numbers(self) -> None:
        """Before notes are deleted: their numbers are not given to others, for an AI and the audit log name
        notes by them. A setting, so that older versions can read the case."""
        with self.tx() as c:
            last = c.execute("SELECT COALESCE(MAX(id), 0) FROM notes").fetchone()[0]
            if last > self._last_note(c):
                self.set_settings({LAST_NOTE: last})

    def has_address(self, urls: Sequence[str], *, below: bool = False) -> bool:
        """Was one of these addresses read, or does an attribute of something that was found hold it? A page
        that did not answer as one (not found, blocked) was not read. ``below``: only whether a page was read
        whose address begins with one of them."""
        marks = " OR ".join(["substr(url, 1, length(?)) = ?" if below else "url = ?"] * len(urls))
        args = [x for u in urls for x in ([u, u] if below else [u])]
        if any(not _NOT_READ.match(r[0].removeprefix(IMPORTED)) for r in
               self._q(f"SELECT note FROM evidence WHERE {marks}", tuple(args))):  # nosec B608
            return True
        if below:
            return False
        some = " OR ".join(["instr(attrs_json, ?)"] * len(urls))
        return bool(self._q(  # what an AI typed itself is no find
            f"SELECT 1 FROM entities WHERE ({some}) AND instr(attrs_json, ?) = 0 LIMIT 1",  # nosec B608
            (*(json.dumps(x, ensure_ascii=False) for x in urls), f'"{AI_INPUT}"')))

    def missing_page(self, urls: Sequence[str]) -> int:
        """404 or 410 when one of these addresses was opened and that was the answer, else 0. The runs know
        the address that was asked, the evidence the one that answered (one row for equal pages).
        What only an imported archive says does not count: nobody opened it here."""
        marks = ", ".join("?" * len(urls))
        came, rows = self.came_until(), self._q(
            f"SELECT note FROM evidence WHERE url IN ({marks})", tuple(urls))  # nosec B608
        # a case that an older version has imported does not mark what is the sender's
        said = [] if came and not self.settings().get("evidence_marked") else [r[0] for r in rows]
        for r in self._q(f"SELECT stats_json FROM runs WHERE entity_id IN ({marks}) AND (? = 0 OR id IN"  # nosec B608
                         " (SELECT json_extract(params_json, '$.run_id') FROM audit WHERE action ="
                         " 'run.start' AND seq > ?))",
                         (*(f"url:{x}" for x in urls), came, came)):
            said += [f"web.page: {n.get('message')}" for x in json.loads(r[0]).get("results") or ()
                     if x.get("module") == "web.page" and x.get("outcome") == "nothing"
                     for n in x.get("notes") or ()]
        return next((int(m[1]) for x in said if (m := _MISSING.match(x))), 0)

    def notes(self, entity_id: str | None = None) -> list[dict[str, Any]]:
        """``source_not_seen`` (1.7.0): the sources that an AI named without having opened or seen them."""
        rows = self._q("SELECT * FROM notes WHERE entity_id = ? ORDER BY ts", (entity_id,)) if entity_id \
            else self._q("SELECT * FROM notes ORDER BY ts")
        return [{**dict(r), **({"source_not_seen": some} if (some := ai_notes.not_seen(r["text"])) and
                               r["actor"].removeprefix(IMPORTED).startswith(("ai:", "mcp:")) else {})}
                for r in rows]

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
        out, texts = [], ai_notes.old_texts(self)
        for r in reversed(rows):
            d = dict(r)
            d["params"] = json.loads(d.pop("params_json")) | texts.get(r["seq"], {})
            out.append(d)
        return out

    def verify_audit(self) -> tuple[bool, str]:
        with self._lock, _named(self.path):
            return audit.verify(self._conn)
