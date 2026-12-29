"""Taking an item out of a case, and deleting a case (docs/releases/0.9.0.md, A3).

Only the investigator can do either. The audit log is never touched: it keeps that the item was there and what
was asked about it, and the hash chain stays whole. It has no text that an AI wrote about the item, except in
entries from before 2.0.0. Besides that the value of a removed item can still be in what belongs to something
else: texts, attributes, notes, evidence and changes of other items, notes of their runs, title, description,
scope, report draft and AI summary of the case, and reports and exports made before. Nothing here is a secure
erase of the disk.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import shutil
import sqlite3
import stat
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import ai_notes, audit
from .detect import detect
from .errors import CaseBusy, CaseDamaged, CaseNotFound
from .findings import SEEN_KEY, STATUS_KEY, findings
from .fsutil import private_umask, remove_old
from .store import BUSY_TIMEOUT, Store, _dumps
from .watch import _NO_ID, HUMANS

if TYPE_CHECKING:
    from .case import Case

log = logging.getLogger(__name__)
_HASH = re.compile(r"\b[0-9a-f]{64}\b")
TRASH = ".deleted-"  # no case can have such a name
TRASH_STALE = 60


def _human(actor: str) -> None:
    if actor not in HUMANS:
        raise PermissionError("only the investigator may remove an item or delete a case")


def _no_run(c: sqlite3.Connection) -> None:
    if c.execute("SELECT 1 FROM runs WHERE status = 'running' LIMIT 1").fetchone():
        raise CaseBusy("a run is going on in this case; stop it or wait for its end")


# --------------------------------------------------------------------------- an item
def _is_about(subject: str, entity_id: str) -> bool:
    """``subject`` of a change: the item, or a relation "a -kind-> b" with it at one end."""
    return (
        subject == entity_id
        or re.match(rf"{re.escape(entity_id)} -\w+-> ", subject) is not None
        or re.search(rf" -\w+-> {re.escape(entity_id)}\Z", subject) is not None
    )


def _names(v: Any, entity_id: str) -> bool:
    """Whether the arguments of an approval name the item, however the value was written."""
    if isinstance(v, dict):
        return any(_names(x, entity_id) for k, x in v.items() if k not in ("action", "level", "modules"))
    if isinstance(v, list):
        return any(_names(x, entity_id) for x in v)
    if not isinstance(v, str):
        return False
    type_, _, value = entity_id.partition(":")
    return (
        v == entity_id
        or v.casefold() == value.casefold()
        or any(x["type"] == type_ and x["value"] == value for x in detect(v[:4096]))
    )


def _own_evidence(c: sqlite3.Connection, entity_id: str, attrs: list[str]) -> list[str]:
    """What only this item uses: linked to it, named by it (``attrs``: its own attributes and those of its
    relations), or saved by a run on it alone and used by nothing. To be asked when the item is gone."""
    mine = {r[0] for r in c.execute("SELECT sha256 FROM evidence_links WHERE entity_id = ?", (entity_id,))}
    mine |= {h for text in attrs for h in _HASH.findall(text)}
    runs = list(c.execute("SELECT entity_id, started, COALESCE(finished, started), modules_json FROM runs"))
    for _, start, end, modules in [r for r in runs if r[0] == entity_id]:
        if any(s <= end and e >= start for other, s, e, _ in runs if other != entity_id):
            continue  # whose answer it was is not known
        names = set(json.loads(modules))
        mine |= {
            r[0]
            for r in c.execute(
                "SELECT sha256, module FROM evidence WHERE retrieved_at BETWEEN ? AND ? AND sha256 NOT IN"
                " (SELECT sha256 FROM evidence_links)",
                (start, end),
            )
            if r[1] in names
        }
    mine &= {r[0] for r in c.execute("SELECT sha256 FROM evidence")}
    mine -= {r[0] for r in c.execute("SELECT sha256 FROM evidence_links WHERE entity_id != ?", (entity_id,))}
    for table in ("entities", "relations") if mine else ():
        for (text,) in c.execute(f"SELECT attrs_json FROM {table}"):  # nosec B608 - the two names above
            mine.difference_update(_HASH.findall(text))
    return sorted(mine)


def _forget(c: sqlite3.Connection, entity_id: str) -> None:
    """The rows that name the item without belonging to it by a foreign key."""
    for run_id, stats in c.execute(
        "SELECT id, stats_json FROM runs WHERE entity_id = ?", (entity_id,)
    ).fetchall():
        st = json.loads(stats)  # that something ran, when and how stays: the method of the case
        if "reason" in st:
            st["reason"] = ""
        for r in st.get("results") or []:
            for n in r.get("notes") or []:
                if isinstance(n, dict) and "message" in n:
                    n["message"] = ""
        c.execute(
            "UPDATE runs SET input = '', entity_id = NULL, stats_json = ? WHERE id = ?", (_dumps(st), run_id)
        )
    rows = c.execute(
        "SELECT id, entity_id, subject FROM changes WHERE entity_id = ?1 OR instr(subject, ?1)", (entity_id,)
    ).fetchall()
    c.executemany(
        "DELETE FROM changes WHERE id = ?",
        [(i,) for i, about, subject in rows if about == entity_id or _is_about(subject, entity_id)],
    )
    # the baselines of other watches: when a source still shows the item, the next check says that it is new
    items = [
        r[0] for r in c.execute("SELECT DISTINCT item FROM watch_items WHERE instr(item, ?)", (entity_id,))
    ]
    c.executemany(
        "DELETE FROM watch_items WHERE item = ?", [(i,) for i in items if entity_id in i.split(_NO_ID)[::2]]
    )
    c.executemany(
        "DELETE FROM approvals WHERE id = ?",
        [
            (i,)
            for i, args in c.execute("SELECT id, args_json FROM approvals").fetchall()
            if _names(json.loads(args), entity_id)
        ],
    )
    ai_notes.forget(c, entity_id)
    for key, value in c.execute(
        "SELECT key, value_json FROM settings WHERE instr(key, ?) = 1", (SEEN_KEY,)
    ).fetchall():
        seen = json.loads(value)
        if isinstance(seen, list) and entity_id in seen:  # an empty list keeps the ones after it valid
            c.execute(
                "UPDATE settings SET value_json = ? WHERE key = ?",
                (_dumps([i for i in seen if i != entity_id]), key),
            )


def _wipe(store: Store) -> bool:
    """``secure_delete`` has overwritten the rows in the database file; older pages are still in the
    write-ahead log until it is emptied. False: another program is reading the case, so they stay until it has
    closed it."""
    with store._lock:
        try:
            return bool(store._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] == 0)
        except sqlite3.Error as e:
            log.warning("the item was removed, but the log of the case file could not be emptied: %s", e)
            return False


def _own_copy(case: Case, attrs: dict[str, Any]) -> Path | None:
    """The copy that Studio made in ``<case>/files``. A file anywhere else belongs to the investigator."""
    path = attrs.get("path")
    if not isinstance(path, str) or not path or os.path.dirname(path) != str(case.path.resolve() / "files"):
        return None
    try:
        good = stat.S_ISREG(os.lstat(path).st_mode) and not (case.path / "files").is_symlink()
    except (OSError, ValueError):
        return None
    return Path(path) if good else None


def remove_entity(case: Case, entity_id: str, actor: str) -> dict[str, Any]:
    """The item with its relations, notes and watches, the evidence and file copy that nothing else uses."""
    _human(actor)
    store = case.store
    store.mark_interrupted()
    with store.tx() as c:
        _no_run(c)
        ent = store.get_entity(entity_id)
        if ent is None:
            raise LookupError(f"no entity {str(entity_id)[:200]!r}")
        judged = c.execute("SELECT 1 FROM settings WHERE instr(key, ?) = 1", (STATUS_KEY,)).fetchone()
        before = {f["id"] for f in findings(case)} if judged else set()
        relations, notes = store.relations(entity_id), store.notes(entity_id)
        copy = _own_copy(case, ent["attrs"])
        if notes:
            store.keep_note_numbers()
        # its relations, notes and watches go with it
        c.execute("DELETE FROM entities WHERE id = ?", (entity_id,))
        if (
            copy is not None
            and c.execute(
                "SELECT 1 FROM entities WHERE json_extract(attrs_json, '$.path') = ?", (str(copy),)
            ).fetchone()
        ):
            copy = None
        shas = _own_evidence(c, entity_id, [_dumps(x["attrs"]) for x in (ent, *relations)])
        c.execute("DELETE FROM evidence_links WHERE entity_id = ?", (entity_id,))
        c.executemany("DELETE FROM evidence WHERE sha256 = ?", [(s,) for s in shas])
        _forget(c, entity_id)
        if judged:
            gone = before - {f["id"] for f in findings(case)}
            c.executemany("DELETE FROM settings WHERE key = ?", [(STATUS_KEY + i,) for i in gone])
        removed = {
            "relations": len(relations),
            "notes": len(notes),
            "evidence": len(shas),
            "files": int(copy is not None),
        }
        audit.append(
            c, actor, "entity.remove", {"entity": entity_id, **removed, "evidence_sha256": shas[:200]}
        )
    clean = True
    for path in (*(case.files.path_for(s) for s in shas), *([copy] if copy else [])):
        try:
            path.unlink(missing_ok=True)
        except OSError as e:
            log.warning("a file of the removed item is still there: %s", e)
            clean = False
    return {**removed, "wiped": _wipe(store) and clean}


def removed_values(store: Store, types: tuple[str, ...]) -> list[tuple[str, str]]:
    """(type, value) of the items that were removed: a masked report must still hide them in other texts."""
    out = []
    for (params,) in store._q("SELECT params_json FROM audit WHERE action = 'entity.remove' ORDER BY seq"):
        type_, _, value = str(json.loads(params).get("entity") or "").partition(":")
        if type_ in types and value:
            out.append((type_, value))
    return out


# --------------------------------------------------------------------------- a case
def sweep(root: Path) -> None:
    """Remove what a deletion that was killed has left."""
    for p in root.glob(TRASH + "*"):
        with contextlib.suppress(OSError):
            st = p.lstat()
            if stat.S_ISDIR(st.st_mode) and time.time() - st.st_mtime >= TRASH_STALE:
                shutil.rmtree(p)


DAY = 86400
_TEMP = re.compile(r"(?:\.(?:new|import)|osint-(?:export|check))-[a-z0-9_]{8}")
# the names tempfile gives ours: the folders of a case also hold files of the investigator
_PART = re.compile(r"\.tmp-(?:export-|import-)?[a-z0-9_]{8}")
_tidied: set[Path] = set()


def tidy(folder: Path, *, case: bool = False) -> None:
    """Once per program and folder: remove what a killed program has left (contract E10), in the folder of the
    cases and the temporary folder, or in a ``case``."""
    if folder in _tidied:
        return
    _tidied.add(folder)
    if not case:
        for place in (folder, Path(tempfile.gettempdir())):
            with contextlib.suppress(OSError):
                remove_old([p for p in place.iterdir() if _TEMP.fullmatch(p.name)], DAY)
        return
    for name in ("evidence", "reports", "exports", "files"):
        with contextlib.suppress(OSError):
            for e in [] if (folder / name).is_symlink() else list(os.scandir(folder / name)):
                if _PART.fullmatch(e.name) and e.is_file(follow_symlinks=False):
                    remove_old([Path(e.path)], DAY)
                elif name == "evidence" and len(e.name) == 2 and e.is_dir(follow_symlinks=False):
                    remove_old([Path(x.path) for x in os.scandir(e.path) if _PART.fullmatch(x.name)], DAY)


def delete_case(root: Path, name: str, actor: str) -> None:
    """The folder of a case and everything in it. It is moved out of the way first, while no one else can
    write to it, so that nobody ever opens a half of it. A program that still has it open cannot write to it
    later."""
    from .case import validate_name

    _human(actor)
    path = root / validate_name(name)
    db = path / "case.db"
    if path.is_symlink() or db.is_symlink() or not db.is_file():
        raise CaseNotFound(f"no case named {name!r} in {root}")
    sweep(root)
    with private_umask():
        holder = Path(tempfile.mkdtemp(prefix=TRASH, dir=root))
    try:
        try:
            store = Store(db, must_exist=True)
        except CaseDamaged:  # nothing can run in it
            os.rename(path, holder / "case")
        else:
            with contextlib.closing(store):
                _move(store, path, holder / "case")
    except BaseException:
        with contextlib.suppress(OSError):
            holder.rmdir()  # empty: the case was not touched
        raise
    shutil.rmtree(holder)


def _move(store: Store, path: Path, target: Path) -> None:
    try:
        store.mark_interrupted()
        with store.tx() as c:
            _no_run(c)
            for table in ("entities", "runs", "evidence", "audit", "settings"):
                c.execute(
                    f"CREATE TRIGGER deleted_{table} BEFORE INSERT ON {table} BEGIN"  # nosec B608
                    " SELECT RAISE(ABORT, 'this case was deleted'); END"
                )
            os.rename(path, target)
    except sqlite3.OperationalError as e:
        if "locked" not in str(e) and "busy" not in str(e):
            raise
        raise CaseBusy(f"another program is writing to this case (waited {BUSY_TIMEOUT:g} s)") from e
