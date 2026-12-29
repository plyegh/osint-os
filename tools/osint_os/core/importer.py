"""``osint case import``: take over a case archive written by ``export.py`` (contract E4).

The archive is hostile input. Nothing in it is trusted:

* container: the size is limited while decompressing; only regular files with a name our export writes,
  each one listed in the manifest (which comes first) with the right SHA-256;
* database: never opened as a case. Its schema must be exactly one of ours (so no triggers, views,
  virtual tables or generated columns of its own), then every row is checked and written to a new database;
* the case is built in a private directory beside the others and renamed when complete.

Not taken over: the permission for outside AI services, approvals (an approved one would open a door on
this computer), the scope, the "analyst" mark (it lets an AI client send the name to DNS servers), local
paths, reports (web pages; make them again) and the draft of the next one, earlier versions of the summary of
an AI, the ticks in the guides, the schedule of watches. Notes and that summary are marked as the sender's
(``imported:`` before the author, and before the note of evidence), results about files and pictures too
(``from_sender``, store.py), until the module that makes them runs here. The audit log is taken over as it is,
its chain would break otherwise; the chain proves that nothing was changed after the fact, not who wrote it.
"""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import math
import os
import re
import shutil
import sqlite3
import stat
import subprocess  # nosec B404 - argv list only (zstd fallback)
import tarfile
import tempfile
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import IO, Any

from . import ai_notes, ai_summary, audit, ocr_langs
from .case import DESCRIPTION_BY, MAX_NOTE, Case, by_ai, clean_title, looks_like_local_path, validate_name
from .entities import LEVEL_ORDER, Entity, InvalidEntity, Relation, entity_id
from .errors import CaseDamaged, InvalidCaseName
from .export import allowed_name
from .findings import SEEN_KEY, STATUS_KEY, STATUSES
from .fsutil import ensure_private_dir, held_dir, private_umask, remove_old
from .schema import MIGRATIONS, _split, migrate
from .store import (
    _JSON_LIMIT,
    CERTIFICATE,
    CHECKED_HERE,
    FILE_FACTS,
    FROM_SENDER,
    IMPORTED,
    LAST_NOTE,
    OTHERS,
    PARTS,
    Store,
    _dumps,
    sender_sightings,
)

MAX_TOTAL = 16 << 30            # unpacked
MAX_FILE = 2 << 30
# With these two limits a hostile case takes less than 1 GB when a report of it is made (measured with wide
# characters, tiny elements and tiny rows); an honest one with 50,000 entities needs 100 MB and 3.7 million.
MAX_DB = 144 << 20
MAX_MANIFEST = 16 << 20
MAX_FILES = 50_000
MAX_ROWS = 500_000              # per table
# Memory: "{}," is 3 bytes in the database and about 70 when it is read. Counted before anything is parsed.
MAX_ELEMENTS = 100_000          # in one JSON value
MAX_WEIGHT = 6_000_000          # elements of the whole case; a row counts as ROW_WEIGHT of them
ROW_WEIGHT = 8
PART_CHARS, PART_ROWS = 1 << 20, 2000      # shown at a time when the pages are tried
MAX_SQL = 1 << 16               # our longest statement is far shorter
MAX_RATIO, RATIO_FREE = 200, 64 << 20      # unpacked / packed, checked after the first 64 MB
MAX_PAX = 16 << 10
MAX_DEPTH = 50
DISK_RESERVE = 256 << 20
DB_SECONDS = 300
CHECK_SECONDS = 600
STALE = 60                      # a running import holds a lock; this is for the moment before it has it
_CHUNK = 1 << 20
_BLOCK = tarfile.BLOCKSIZE
_MAGIC = b"\x28\xb5\x2f\xfd"
_SHA = re.compile(r"[0-9a-f]{64}")
_STRING = re.compile(r'"(?:[^"\\]++|\\.)*+"?', re.DOTALL)     # linear, also when the end is missing
_FINDING_ID = re.compile(r"[0-9a-f]{16}")
_END_OF_TIME = 253402300800.0   # year 10000
_MAX_ID = 1 << 53               # SQLite stops giving out ids after the largest one


class ImportRefused(ValueError):
    """The archive is not taken over. ``code``: not_an_archive, damaged, too_large, no_space, bad_name,
    bad_member, manifest, hash, schema, newer, bad_data, audit."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _show(name: object) -> str:
    return repr(str(name)[:120])


# --------------------------------------------------------------------------- container
class _Stream:
    """Exact reads from the decompressor, with a hard limit on what comes out."""

    def __init__(self, raw: IO[bytes], limit: int) -> None:
        self._raw, self._left = raw, limit

    def _pull(self, n: int) -> bytes:
        try:
            return self._raw.read(n)
        except (EOFError, OSError, ValueError) as e:
            raise ImportRefused("damaged", f"the archive is damaged: {e}") from e

    def some(self, n: int) -> bytes:
        data = self._pull(min(n, _CHUNK, self._left + 1))
        self._left -= len(data)
        if self._left < 0:
            raise ImportRefused("too_large", "the archive unpacks to more than is allowed for its size")
        return data

    def exactly(self, n: int) -> bytes:
        parts = []
        while n:
            data = self.some(n)
            if not data:
                raise ImportRefused("damaged", "the archive is cut off")
            parts.append(data)
            n -= len(data)
        return b"".join(parts)


@contextlib.contextmanager
def _decompressed(fh: IO[bytes]) -> Iterator[IO[bytes]]:
    """The plain bytes of ``fh``; a damaged end is an error (checked when the caller has read all)."""
    try:
        from compression import zstd  # type: ignore[import-not-found]  # Python >= 3.14
    except ImportError:
        zstd = None
    if zstd is not None:
        options = {zstd.DecompressionParameter.window_log_max: 27}
        try:
            with zstd.ZstdFile(fh, options=options) as plain:
                yield plain
        except zstd.ZstdError as e:
            raise ImportRefused("damaged", f"the archive is damaged: {e}") from e
        return
    binary = shutil.which("zstd")
    if binary is None:
        raise RuntimeError("zstd is required for import (Python < 3.14 and no zstd binary)")
    proc = subprocess.Popen([binary, "-dcq", "-M128MB"], stdin=fh, stdout=subprocess.PIPE,  # nosec B603
                            stderr=subprocess.DEVNULL)
    try:
        if proc.stdout is None:     # pragma: no cover - PIPE was asked for
            raise RuntimeError("no output from zstd")
        yield proc.stdout
        if proc.wait(timeout=30):
            raise ImportRefused("damaged", "the archive is damaged")
    finally:
        if proc.poll() is None:
            proc.kill()
        if proc.stdout is not None:
            proc.stdout.close()
        proc.wait()


def _pax(data: bytes) -> dict[str, str]:
    """The records of an extended header. Ours hold the name and the time of a file, nothing else."""
    out: dict[str, str] = {}
    while data:
        m = re.match(rb"([1-9][0-9]{0,4}) ([a-zA-Z.]{1,40})=", data)
        size = int(m[1]) if m else 0
        if not m or not m.end() < size <= len(data) or data[size - 1:size] != b"\n":
            raise ImportRefused("bad_member", "the archive has a broken file header")
        key = m[2].decode()
        if key not in ("path", "mtime") or key in out:
            raise ImportRefused("bad_member", f"the archive has a file header we never write ({key})")
        try:
            out[key] = data[m.end():size - 1].decode("utf-8")
        except UnicodeDecodeError as e:
            raise ImportRefused("bad_name", "a file name in the archive is not UTF-8") from e
        data = data[size:]
    return out


def _next_member(s: _Stream) -> tuple[str, int] | None:
    """(name, size) of the next regular file, None at the end. tarfile is used for the fixed-size header
    only: it reads extended headers of any length into memory and follows links and sparse maps."""
    name = None
    while True:
        head = s.exactly(_BLOCK)
        if not head.strip(b"\0"):
            while rest := s.some(_CHUNK):
                if rest.strip(b"\0"):
                    raise ImportRefused("bad_member", "there is something behind the end of the archive")
            return None
        try:
            info = tarfile.TarInfo.frombuf(head, "utf-8", "strict")
        except (tarfile.HeaderError, ValueError) as e:
            raise ImportRefused("bad_member", f"the archive has a broken file header: {e}") from e
        if info.type == tarfile.XHDTYPE and name is None:
            if not 0 < info.size <= MAX_PAX:
                raise ImportRefused("bad_member", "the archive has an oversized file header")
            name = _pax(s.exactly(info.size + -info.size % _BLOCK)[:info.size]).get("path", "")
            continue
        if info.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or info.size < 0:
            raise ImportRefused("bad_member", f"{_show(info.name)} is not a regular file")
        if info.size > MAX_FILE:
            raise ImportRefused("too_large", f"{_show(info.name)} is larger than {MAX_FILE >> 20} MB")
        return name or info.name, info.size


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len(out := dict(pairs)) != len(pairs):
        raise ValueError("a name is listed twice")
    return out


def _elements(text: str, limit: int) -> int:
    """At least as many as the values in a JSON text; commas in strings are told apart when it matters."""
    n = sum(map(text.count, ",[{"))
    if n > limit:
        text = _STRING.sub("", text)
        n = sum(map(text.count, ",[{"))
    if n > limit:
        raise ImportRefused("too_large", f"an entry of the case has more than {limit} elements")
    return n


def _parse_json(text: str | bytes, pairs: Callable[[list[tuple[str, Any]]], Any] | None = None) -> Any:
    """Limited depth, no infinite numbers; ValueError for everything that is not good."""
    def number(s: str) -> float | None:
        f = float(s)
        return f if math.isfinite(f) else None

    try:
        obj = json.loads(text, parse_constant=lambda _: None, parse_float=number, object_pairs_hook=pairs)
    except RecursionError as e:
        raise ValueError("nested too deep") from e
    level, depth = [obj], 0
    while level := [v for x in level if isinstance(x, dict | list)
                    for v in (x.values() if isinstance(x, dict) else x)]:
        depth += 1
        if depth > MAX_DEPTH:
            raise ValueError("nested too deep")
    return obj


def _read_manifest(s: _Stream) -> tuple[str, dict[str, str]]:
    first = _next_member(s)
    top, _, rel = first[0].partition("/") if first else ("", "", "")
    if first is None or rel != "MANIFEST.json":
        raise ImportRefused("manifest", "this is not a case archive: it does not begin with a manifest")
    if not 0 < first[1] <= MAX_MANIFEST:
        raise ImportRefused("manifest", "the manifest has an impossible size")
    raw = s.exactly(first[1] + -first[1] % _BLOCK)[:first[1]]
    try:
        _elements(raw.decode("utf-8"), 2 * MAX_FILES)
        data = _parse_json(raw, _unique)
        files = data["files"]
        validate_name(data["case"])
        good = isinstance(files, dict) and "case.db" in files and data["case"] == top and all(
            isinstance(v, str) and _SHA.fullmatch(v) for v in files.values())
    except ImportRefused:
        raise
    except (InvalidCaseName, ValueError, KeyError, TypeError) as e:
        raise ImportRefused("manifest", "the manifest of the archive cannot be read") from e
    if not good:
        raise ImportRefused("manifest", "the manifest of the archive cannot be read")
    if len(files) > MAX_FILES:
        raise ImportRefused("too_large", f"the archive has more than {MAX_FILES} files")
    for rel in files:
        if not allowed_name(rel):
            raise ImportRefused("bad_name", f"{_show(rel)} does not belong in a case")
    return top, files


def _unpack(s: _Stream, top: str, files: dict[str, str], db: Path, case_dir: Path,
            keep: bool) -> dict[str, int]:
    """Write the listed files; returns their sizes. Reports are checked, but not kept; without ``keep`` only
    the database is."""
    sizes: dict[str, int] = {}
    while (m := _next_member(s)) is not None:
        name, size = m
        head, _, rel = name.partition("/")
        if head != top or not allowed_name(rel):
            raise ImportRefused("bad_name", f"{_show(name)} does not belong in a case")
        if rel not in files or rel in sizes:
            raise ImportRefused("manifest", f"{_show(rel)} is " + (
                "in the archive twice" if rel in sizes else "not listed in the manifest"))
        if rel == "case.db" and size > MAX_DB:
            raise ImportRefused("too_large", f"the database is larger than {MAX_DB >> 20} MB")
        path = (db if rel == "case.db" else case_dir / rel if keep and not rel.startswith("reports/")
                else Path(os.devnull))
        if path != Path(os.devnull) and shutil.disk_usage(case_dir).free < size + DISK_RESERVE:
            raise ImportRefused("no_space", "there is not enough free disk space for this case")
        if path.is_relative_to(case_dir):
            ensure_private_dir(path.parent)
        digest, left = hashlib.sha256(), size
        flags = os.O_WRONLY | os.O_NOFOLLOW | (0 if path == Path(os.devnull) else os.O_CREAT | os.O_EXCL)
        with os.fdopen(os.open(path, flags, 0o600), "wb") as fh:
            while left:
                data = s.some(left)
                if not data:
                    raise ImportRefused("damaged", "the archive is cut off")
                digest.update(data)
                fh.write(data)
                left -= len(data)
        s.exactly(-size % _BLOCK)
        if digest.hexdigest() != files[rel] or rel.startswith("evidence/") and rel[-64:] != files[rel]:
            raise ImportRefused("hash", f"{_show(rel)} is not the file it says it is (wrong SHA-256)")
        sizes[rel] = size
    if missing := files.keys() - sizes.keys():
        raise ImportRefused("manifest", f"{_show(min(missing))} is listed, but not in the archive")
    return sizes


# --------------------------------------------------------------------------- foreign database
def _master(conn: sqlite3.Connection) -> list[tuple[str, str, str, str]]:
    rows = conn.execute("SELECT type, name, tbl_name, sql FROM sqlite_master").fetchmany(1000)
    return sorted((str(t), str(n), str(b), " ".join(str(sql).split())) for t, n, b, sql in rows)


def _our_schema(version: int) -> list[tuple[str, str, str, str]]:
    with contextlib.closing(sqlite3.connect(":memory:", isolation_level=None)) as conn:
        migrate(conn)
        ledger = [r for r in _master(conn) if r[2] == "schema_migrations"]
    with contextlib.closing(sqlite3.connect(":memory:", isolation_level=None)) as conn:
        for script in MIGRATIONS[:version]:
            for stmt in _split(script):
                conn.execute(stmt)
        return sorted(ledger + _master(conn))


@contextlib.contextmanager
def _foreign(db: Path) -> Iterator[tuple[sqlite3.Connection, int]]:
    """(read-only connection, schema version) of a database that is exactly like one of ours."""
    with contextlib.closing(sqlite3.connect(f"{db.as_uri()}?mode=ro&immutable=1", uri=True,
                                            isolation_level=None)) as conn:
        try:
            conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_SQL)     # the schema is read first
            conn.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
            for option, on in ((sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True),
                               (sqlite3.SQLITE_DBCONFIG_TRUSTED_SCHEMA, False),
                               (sqlite3.SQLITE_DBCONFIG_ENABLE_TRIGGER, False),
                               (sqlite3.SQLITE_DBCONFIG_ENABLE_VIEW, False)):
                conn.setconfig(option, on)
            conn.execute("PRAGMA cell_size_check=ON")
            conn.execute("PRAGMA mmap_size=0")
            end = time.monotonic() + DB_SECONDS
            conn.set_progress_handler(lambda: time.monotonic() > end, 100_000)
            master = _master(conn)
            version = next((v for v in range(len(MIGRATIONS), 0, -1) if master == _our_schema(v)), 0)
            if not version:
                ledger = [r for r in _our_schema(1) if r[1] == "schema_migrations"]
                newer = "SELECT MAX(version) > ? FROM schema_migrations"
                if ledger[0] in master and conn.execute(newer, (len(MIGRATIONS),)).fetchone()[0] == 1:
                    raise ImportRefused("newer", "this case was written by a newer version of OSINT OS")
                raise ImportRefused("schema", "the database in the archive is not one of ours")
            conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 32 << 20)
            # finds pages used twice, indexes that hide rows, broken CHECK / UNIQUE / NOT NULL
            if conn.execute("PRAGMA integrity_check(1)").fetchone()[0] != "ok":
                raise ImportRefused("damaged", "the database in the archive is damaged")
            yield conn, version
        except (sqlite3.Error, UnicodeError, CaseDamaged) as e:
            raise ImportRefused("damaged", f"the database in the archive cannot be read: {e}") from e


class _Bad(ValueError):
    pass


def _text(v: Any, limit: int = 4096, *, empty: bool = True) -> str:
    if not isinstance(v, str) or len(v) > limit or not (v or empty):
        raise _Bad("a text that is missing, too long or not a text")
    return v


def _time(v: Any) -> float:
    if not isinstance(v, int | float) or not 0 <= v < _END_OF_TIME:
        raise _Bad("an impossible time")
    return min(float(v), time.time())       # nothing of the sender is newer than the import


def _count(v: Any) -> int:
    if type(v) is not int or not 0 <= v < _MAX_ID:
        raise _Bad("an impossible number")
    return v


def _json(v: Any, kind: type) -> Any:
    obj = _parse_json(_text(v, _JSON_LIMIT, empty=False))
    if type(obj) is not kind:
        raise _Bad(f"expected a {kind.__name__}")
    return obj


def _texts(v: Any) -> list[str]:
    return [_text(x) for x in _json(v, list)]


_COUNTS = frozenset({"watch_id", "changes", "waiting", "left_out", "old_changes_dropped", "modules", "errors",
                     "skipped", "entities", "relations", "evidence", "not_checked"})


def _known_params(p: dict[str, Any]) -> None:
    """What the pages read of an entry about a run, a module or a watch. In the audit log ``modules`` of
    ``run.start`` and ``not_checked`` are the names; a run counts them."""
    if any(not isinstance(p.get(k, ""), str) for k in ("run_id", "module", "message", "code")) \
            or p.get("net", "direct") not in ("direct", "tor", "proxy"):
        raise _Bad("broken row")
    for k in p.keys() & {*_COUNTS, "baseline", "findings"}:
        if isinstance(v := p[k], list) and k in ("modules", "baseline", "not_checked"):
            for x in v:
                _text(x)
        elif k == "baseline":
            raise _Bad("a list that is none")
        else:
            _count(v)


def _results(rows: Any) -> None:
    """The outcome of each module of a run: flat texts, and notes of flat texts."""
    if not isinstance(rows, list) or len(rows) > 10_000:
        raise _Bad("broken results")
    for r in rows:
        if not isinstance(r, dict):
            raise _Bad("broken results")
        for k, v in r.items():
            if k == "notes":
                _results([{**n, "notes": []} if isinstance(n, dict) else n for n in v]
                         if isinstance(v, list) else v)
            elif isinstance(v, dict | list):
                raise _Bad("broken results")


#: also marked at items of other types, where they have no business to be, or say where something was found
_MARKED = frozenset({*PARTS, "exif", "ai_generated", "ocr_text", "hidden_text", "frame_times", "source_url"})


def _sent(attrs: dict[str, Any], type_: str) -> dict[str, Any]:
    """The attributes of an item, the results of the sender about a file, picture or certificate
    marked (store.py)."""
    a = {k: v for k, v in attrs.items() if k not in (FROM_SENDER, CHECKED_HERE)}
    for part in PARTS:
        if isinstance(v := a.get(part), dict):
            a[part] = {**v, CHECKED_HERE: False}
        elif isinstance(v, list):
            a[part] = [{**x, CHECKED_HERE: False} if isinstance(x, dict) else x for x in v]
    marked = a.keys() - (FILE_FACTS - {"source_url"}) if type_ in ("file", "image") else \
        a.keys() & (_MARKED | CERTIFICATE if type_ == "certificate" else _MARKED)
    if names := sorted(marked):
        a |= {FROM_SENDER: names, CHECKED_HERE: False}
    return a


class _Rows:
    """Checks the rows of the foreign database and writes them to ours."""

    def __init__(self, src: sqlite3.Connection, dst: sqlite3.Connection, *, sizes: dict[str, int],
                 added: dict[str, str]) -> None:
        self.src, self.dst = src, dst
        self.sizes = sizes
        self.added = added              # sha256 -> final path of a file in <case>/files
        self.names: dict[str, str] = {}         # entity id -> name of a file entity, "" for others
        self.evidence: set[str] = set()
        self.missing = 0                        # evidence whose file is not in the archive
        self.left = MAX_WEIGHT

    def each(self, table: str, columns: str, order: str = "rowid") -> Iterator[tuple[Any, ...]]:
        parsed = [i for i, c in enumerate(columns.split(", ")) if c.endswith("_json")]
        for n, row in enumerate(self.src.execute(
                f"SELECT {columns} FROM {table} NOT INDEXED ORDER BY {order}")):  # nosec B608 - own constants
            if n >= MAX_ROWS:
                raise ImportRefused("too_large", f"the case has more than {MAX_ROWS} {table}")
            self.left -= ROW_WEIGHT + sum(_elements(row[i], MAX_ELEMENTS) for i in parsed
                                          if isinstance(row[i], str) and len(row[i]) <= _JSON_LIMIT)
            if self.left < 0:
                raise ImportRefused("too_large", "the case has more data than can be shown at once")
            yield row

    def insert(self, table: str, *values: Any) -> None:
        marks = ",".join("?" * len(values))
        self.dst.execute(f"INSERT INTO {table} VALUES ({marks})", values)  # nosec B608 - own constants

    def copy(self, version: int) -> None:
        steps: list[Callable[[], None]] = [self.audit, self.entities, self.relations, self.files, self.links,
                                           self.runs, self.notes, self.settings]
        if version >= 2:
            steps += [self.watches, self.baselines, self.changes]
        for step in steps:
            try:
                step()
            except ImportRefused:
                raise
            except (ValueError, KeyError, TypeError, OverflowError, RecursionError,
                    sqlite3.IntegrityError, sqlite3.DataError) as e:
                code = "audit" if step == self.audit else "bad_data"
                raise ImportRefused(
                    code, f"the case has a broken entry ({step.__name__}): {str(e)[:200]}") from e

    def audit(self) -> None:
        for seq, ts, actor, action, params, result, prev, digest in self.each(
                "audit", "seq, ts, actor, action, params_json, result, prev_hash, hash"):
            if type(seq) is not int or type(ts) is not float:
                raise _Bad("broken row")
            _time(ts)
            p = _json(params, dict)
            if _text(action, 200).startswith(("module.", "run.", "watch.")):
                _known_params(p)
            self.insert("audit", seq, ts, _text(actor, 200), action, params, _text(result), _text(prev, 64),
                        _text(digest, 64))
        ok, why = audit.verify(self.dst)
        if not ok or not self.dst.execute("SELECT 1 FROM audit").fetchone():
            raise ImportRefused("audit", why if not ok else "the audit log is empty")

    def entities(self) -> None:
        for eid, type_, value, attrs, sources, tags, first, last in self.each(
                "entities", "id, type, value, attrs_json, sources_json, tags_json, first_seen, last_seen"):
            if entity_id(_text(type_, 40), _text(value)) != _text(eid):
                raise InvalidEntity(f"{_show(eid)} does not name its value")
            a = _json(attrs, dict)
            # a path of another computer must not make a module read a file of this one
            is_file = a.pop("path", None) is not None and type_ in ("file", "image")
            if is_file and (sha := a.get("sha256")) and isinstance(sha, str) and sha in self.added:
                a["path"] = self.added[sha]
            a = _sent(a, type_)
            ent = Entity(type_, value)
            self.names[eid] = ent.value if type_ in ("file", "image") else ""
            self.insert("entities", eid, type_, ent.value, _dumps(a), _dumps(_texts(sources)),
                        _dumps(_texts(tags)), _time(first), _time(last), "untrusted")

    def relations(self) -> None:
        for rid, src, dst, kind, source, attrs, ts in self.each(
                "relations", "id, src, dst, kind, source, attrs_json, ts"):
            rel = Relation(_text(src), _text(dst), _text(kind, 40), _text(source, 200), _json(attrs, dict),
                           _time(ts))
            rel.attrs.pop(CHECKED_HERE, None)
            if theirs := sender_sightings({OTHERS: rel.attrs.pop(OTHERS, None)}):
                rel.attrs[OTHERS] = theirs
            if rel.attrs.get("role") == "looks_alike" or kind == "located_at" and self.names.get(src):
                rel.attrs[CHECKED_HERE] = False
            if rel.id != rid or src not in self.names or dst not in self.names:
                raise InvalidEntity(f"relation {_show(rid)} does not fit its ends")
            self.insert("relations", rid, src, dst, kind, source, _dumps(rel.attrs), rel.ts)

    def files(self) -> None:
        for sha, module, url, type_, size, at, note in self.each(
                "evidence", "sha256, module, url, content_type, size, retrieved_at, note"):
            if not _SHA.fullmatch(_text(sha, 64)) or _count(size) != size \
                    or self.sizes.get(f"evidence/{sha[:2]}/{sha}", size) != size:
                raise _Bad("evidence that does not fit its file")
            self.evidence.add(sha)
            self.missing += f"evidence/{sha[:2]}/{sha}" not in self.sizes
            # an older version, which does not know the mark, reads it as a part of the note
            note = (IMPORTED + _text(note).removeprefix(IMPORTED))[:4096]
            self.insert("evidence", sha, _text(module, 200), _text(url), _text(type_, 200), size, _time(at),
                        note)

    def links(self) -> None:
        for sha, eid in self.each("evidence_links", "sha256, entity_id"):
            if sha not in self.evidence:
                raise _Bad("a link to evidence that is not there")
            self.insert("evidence_links", sha, _text(eid, 4300, empty=False))

    def runs(self) -> None:
        for rid, actor, text, eid, level, modules, start, end, status, stats in self.each(
                "runs", "id, actor, input, entity_id, level_max, modules_json, started, finished, status,"
                        " stats_json"):
            if level not in LEVEL_ORDER:
                raise _Bad("unknown level")
            st = _json(stats, dict)
            st.pop("owner", None)       # a process of the other computer
            _results(st.get("results", []))
            if any(isinstance(v, dict | list) or k in _COUNTS and type(v) is not int
                   for k, v in st.items() if k != "results"):
                raise _Bad("broken run")
            text = self.names.get(_text(eid) if eid is not None else "") or (
                os.path.basename(text) if looks_like_local_path(_text(text)) else text)
            start, end = _time(start), None if end is None else _time(end)
            if _text(status, 40) == "running":
                status, end = "interrupted", start
            self.insert("runs", _text(rid, 200, empty=False), _text(actor, 200), _text(text), eid, level,
                        _dumps(_texts(modules)), start, end, status, _dumps(st))

    def notes(self) -> None:
        for nid, eid, ts, actor, text in self.each("notes", "id, entity_id, ts, actor, text"):
            if eid not in self.names:
                raise _Bad("a note on nothing")
            who = IMPORTED + _text(actor, 200).removeprefix(IMPORTED)
            self.insert("notes", _count(nid), eid, _time(ts), who, _text(text, MAX_NOTE))

    def settings(self) -> None:
        keep: dict[str, Any] = {"title": "", "description": "", "scope": [], "allow_external_llm": False,
                                "created": 0.0}
        for key, value in self.each("settings", "key, value_json"):
            v = _parse_json(_text(value, _JSON_LIMIT))
            kind, _, fid = _text(key, 200).partition(":")
            if key == "title":
                keep[key] = clean_title(_text(v))
            elif key == "description":
                keep[key] = _text(v, 10_000)
            elif key == "created":
                keep[key] = _time(v)
            elif key == ocr_langs.KEY:              # left out in a strange form: the default holds then
                with contextlib.suppress(ValueError, TypeError):
                    keep[key] = ocr_langs.well_formed(v)
            elif key == ai_summary.KEY:             # marked as the sender's, like the notes
                if (theirs := ai_summary.imported(v, time.time())) is not None:
                    keep[key] = theirs
            elif key == DESCRIPTION_BY:             # an AI wrote the description: still so, says the sender
                if by_ai(v):
                    keep[key] = IMPORTED + v.removeprefix(IMPORTED)
            elif kind + ":" == ai_notes.WAS and fid.isdecimal() and len(fid) < 16:
                if (was := ai_notes.imported_text(v)) is not None:
                    keep[key] = was
            elif key == LAST_NOTE:
                keep[key] = _count(v)
            elif key in ("report", "guides"):       # the sender's text and author, the sender's work steps
                continue
            elif kind + ":" in (STATUS_KEY, SEEN_KEY):
                ok = v in STATUSES if kind + ":" == STATUS_KEY else v is None or isinstance(v, list) and all(
                    isinstance(x, str) for x in v)
                if not ok or not _FINDING_ID.fullmatch(fid):
                    raise _Bad("broken finding status")
                keep[key] = v
        for key, v in keep.items():
            self.insert("settings", key, _dumps(v))

    def watches(self) -> None:
        for wid, eid, modules, created, last, run, missed, seen, checks in self.each(
                "watches", "id, entity_id, modules_json, created, last_run, last_run_id, not_checked_json,"
                           " seen, checks"):
            if self.names.get(eid) != "":
                raise _Bad("a watch of nothing")
            rows = _json(missed, list)
            if any(not isinstance(r, dict) or not all(isinstance(r.get(k), str) for k in (
                    "module", "code", "message")) for r in rows):
                raise _Bad("broken watch")
            # requests go out on a schedule only when somebody has asked for it on this computer
            self.insert("watches", _count(wid), eid, _dumps(_texts(modules)), "manual", _time(created),
                        None if last is None else _time(last), None if run is None else _text(run, 200),
                        _dumps(rows), _count(seen), _count(checks))

    def baselines(self) -> None:
        for wid, module, holes, empty, returned in self.each(
                "watch_modules", "watch_id, module, holes_json, empty, returned"):
            self.insert("watch_modules", _count(wid), _text(module, 200), _dumps(_texts(holes)),
                        int(bool(_count(empty))), _count(returned))
        for wid, module, item, attrs, missed in self.each(
                "watch_items", "watch_id, module, item, attrs_json, missed"):
            if _text(item, 13_000).count("\t") not in (0, 2):      # an entity, or a relation in three parts
                raise _Bad("broken baseline")
            self.insert("watch_items", _count(wid), _text(module, 200), item, _dumps(_json(attrs, dict)),
                        min(_count(missed), 2))

    def changes(self) -> None:
        top = 0
        for cid, wid, eid, run, ts, module, kind, subject, attr, old, new in self.each(
                "changes", "id, watch_id, entity_id, run_id, ts, module, kind, subject, attr, old_json,"
                           " new_json"):
            top = max(top, _count(wid))
            self.insert("changes", _count(cid), wid, _text(eid, 4300), _text(run, 200), _time(ts),
                        _text(module, 200), _text(kind, 40), _text(subject, 13_000), _text(attr),
                        *(_dumps(_parse_json(_text(v, _JSON_LIMIT))) for v in (old, new)))
        # the id of a removed watch is not given out again: its changes are still here
        top = max(top, self.dst.execute("SELECT COALESCE(MAX(id), 0) FROM watches").fetchone()[0])
        self.dst.execute("DELETE FROM sqlite_sequence WHERE name = 'watches'")
        self.dst.execute("INSERT INTO sqlite_sequence(name, seq) VALUES ('watches', ?)", (top,))


def _copy_rows(db: Path, store: Store, sizes: dict[str, int], added: dict[str, str]) -> int:
    """Returns how many files of evidence the archive does not have."""
    with _foreign(db) as (src, version), store.tx() as dst:
        rows = _Rows(src, dst, sizes=sizes, added=added)
        rows.copy(version)
        return rows.missing


# table -> what one row of it costs to show
_SHOWN = {"entities": "length(value) + length(attrs_json) + length(sources_json) + length(tags_json)",
          "relations": "length(attrs_json)", "evidence": "length(url) + length(note)",
          "runs": "length(input) + length(stats_json)", "audit": "length(params_json)",
          "notes": "length(text)", "changes": "length(subject)"}


def _parts(conn: sqlite3.Connection, table: str) -> Iterator[tuple[int, int]]:
    """Ranges of rows that are small enough to be shown at once; a relation comes with its ends."""
    rows = f"SELECT rowid, {_SHOWN[table]} FROM main.{table}"       # nosec B608 - own constants
    if table == "relations":
        rows = ("SELECT r.rowid, length(r.attrs_json) + length(a.attrs_json) + length(b.attrs_json)"
                " FROM main.relations r JOIN main.entities a ON a.id = r.src"
                " JOIN main.entities b ON b.id = r.dst")
    first = last = None
    size = n = 0
    for rowid, chars in conn.execute(rows + " ORDER BY 1"):
        if first is not None and (size + chars > PART_CHARS or n >= PART_ROWS):
            yield first, last or first
            first, size, n = None, 0, 0
        first, last, size, n = rowid if first is None else first, rowid, size + chars, n + 1
    yield first or 0, last or 0


def _look_at(conn: sqlite3.Connection, table: str, lo: int, hi: int) -> None:
    """Hide the rest of the case behind temporary views: SQLite finds them before the tables."""
    here = f"rowid BETWEEN {int(lo)} AND {int(hi)}"
    where = dict.fromkeys((*_SHOWN, "evidence_links"), "0") | {table: here}
    if table == "relations":
        where["entities"] = " OR ".join(
            f"id IN (SELECT {end} FROM main.relations WHERE {here})" for end in ("src", "dst"))  # nosec B608
    if table == "evidence":
        where["evidence_links"] = f"sha256 IN (SELECT sha256 FROM main.evidence WHERE {here})"  # nosec B608
    for name, rows in where.items():
        conn.execute(f"DROP VIEW IF EXISTS temp.{name}")
        conn.execute(f"CREATE TEMP VIEW {name} AS SELECT {'rowid, ' * (name == 'runs')}*"  # nosec B608
                     f" FROM main.{name} WHERE {rows}")


def _check_usable(case_dir: Path) -> None:
    """Draw every page once, a part at a time: attributes of a shape no module writes may break them."""
    from .report import render, report_data
    from .report_options import APPENDICES, MASKS, SECTIONS
    whole = {"sections": SECTIONS, "appendix": APPENDICES, "mask": MASKS}
    end = time.monotonic() + CHECK_SECONDS
    with Case(case_dir) as case:
        conn = case.store._conn
        try:
            for table in _SHOWN:
                for lo, hi in list(_parts(conn, table)):
                    _look_at(conn, table, lo, hi)
                    render(case, "html", options=whole)
                    # the JSON report, but not in pieces and not indented: that takes much longer
                    json.dumps(report_data(case), ensure_ascii=False, sort_keys=True).encode("utf-8")
                    if time.monotonic() > end:
                        raise ImportRefused("too_large", "the case takes too long to show")
        except ImportRefused:
            raise
        except Exception as e:  # noqa: BLE001 - whatever it is, this case could not be used
            raise ImportRefused("bad_data", f"the case cannot be shown: {type(e).__name__}") from e


# --------------------------------------------------------------------------- the way in
@contextlib.contextmanager
def _opened(archive: Path) -> Iterator[tuple[IO[bytes], int]]:
    fd = os.open(archive, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)       # a FIFO must not block us
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or os.pread(fd, 4, 0) != _MAGIC:
        os.close(fd)
        raise ImportRefused("not_an_archive", "this is not a case archive (.tar.zst)")
    with os.fdopen(fd, "rb", buffering=0) as fh:
        yield fh, st.st_size


def _taken(path: Path) -> bool:
    return path.exists() or path.is_symlink()


def _free_name(root: Path, name: str) -> str:
    """The name itself, or the first of name-2, name-3, ... that is not taken."""
    n, free = 1, name
    while _taken(root / free):
        n += 1
        free = f"{name[:63 - len(str(n))]}-{n}"
    return free


def _rebuild(fh: IO[bytes], size: int, tmp: Path, name: str | None, root: Path | None, actor: str,
             archive_sha256: str = "") -> tuple[Path, str]:
    """Check the archive and make the case of it inside ``tmp``: (its directory, its name). ``root`` is the
    folder it is meant for; without one the archive is only checked."""
    db = tmp / ".incoming.db"         # no case can have this name
    with _decompressed(fh) as plain:
        stream = _Stream(plain, min(MAX_TOTAL, max(RATIO_FREE, MAX_RATIO * size)))
        top, files = _read_manifest(stream)
        name = name or (_free_name(root, top) if root else top)
        target = (root or tmp / "nowhere") / name
        case_dir = ensure_private_dir(tmp / name)
        for sub in ("evidence", "reports", "exports"):
            ensure_private_dir(case_dir / sub)
        sizes = _unpack(stream, top, files, db, case_dir, root is not None)
    store = Store(case_dir / "case.db")
    try:
        missing = _copy_rows(db, store, sizes, {sha: str(target / rel) for rel, sha in files.items()
                                                if rel.startswith("files/")})
        store.set_settings({"imported": {"at": time.time(), "sha256": archive_sha256,
                                         "missing_evidence": missing}, "evidence_marked": True})
        store.audit_append(actor, "case.import", {
            "name": name, "from_case": top, "files": len(files), "database_sha256": files["case.db"],
            "archive_sha256": archive_sha256, "missing_evidence": missing,
            "not_taken_over": ["allow_external_llm", "ai_web", "ai_images", "approvals", "scope", "trust",
                               "local paths", "reports", "report draft", "earlier AI summaries",
                               "guide ticks", "watch schedule"]})
    finally:
        store.close()
    _check_usable(case_dir)
    return case_dir, name


def problem(archive: Path) -> dict[str, str] | None:
    """Why an archive that was just written could not be imported again, None when it can be. It goes the
    same way as an import, up to the end, and keeps nothing. ``code``: as in ``ImportRefused``, or
    ``unchecked`` when this computer could not find out."""
    try:
        with _opened(archive) as (fh, size), held_dir("osint-check-") as tmp:
            _rebuild(fh, size, tmp, None, None, "system")
    except ImportRefused as e:
        return {"code": "unchecked" if e.code == "no_space" else e.code, "message": str(e)[:300]}
    except (OSError, RuntimeError, ValueError, sqlite3.Error, subprocess.SubprocessError) as e:
        return {"code": "unchecked", "message": (str(e) or type(e).__name__)[:300]}
    return None


def import_case(root: Path, archive: Path, *, name: str | None = None, actor: str) -> str:
    """Take over ``archive`` as a new case below ``root``; returns its name. Without ``name`` it is the one in
    the archive, with a number behind it when that is taken. A ``name`` that is taken is an error, said when
    the archive has been found good."""
    if name is not None:
        validate_name(name)
    with _opened(archive) as (fh, size):
        ensure_private_dir(root)
        remove_old(root.glob(".import-*"), STALE)       # a private copy of the case, of a killed import
        with private_umask():
            tmp = Path(tempfile.mkdtemp(prefix=".import-", dir=root))
        lock = os.open(tmp, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            sha = hashlib.file_digest(fh, "sha256").hexdigest()      # type: ignore[arg-type]
            fh.seek(0)
            case_dir, name = _rebuild(fh, size, tmp, name, root, actor, sha)
            target = root / name
            if _taken(target):          # an empty folder would be replaced
                raise FileExistsError(f"case {name!r} already exists; choose another name (--name)")
            try:
                os.rename(case_dir, target)
            except OSError as e:
                if target.exists():
                    raise FileExistsError(f"case {name!r} already exists") from e
                raise
            return name
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
            os.close(lock)
