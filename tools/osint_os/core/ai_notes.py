"""Notes that an AI wrote with the tool ``record``: ``[<certainty>] <text>``, then one line for each source.

An AI may correct or take back what it wrote itself, never a note of anybody else. A corrected note is
changed in its place, one taken back is deleted, so that findings, leads and reports go by what holds now.
The audit log has the length and the SHA-256 of what it said before. The beginning of that text is beside the
log (``WAS``), for the log cannot be changed: it goes when the investigator removes the item.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from typing import TYPE_CHECKING, Any

from . import audit
from .detect import mask_sensitive

if TYPE_CHECKING:
    import sqlite3

    from .store import Store

#: at the end of the line of a source: nobody had opened or seen this address in the case when it was named
NOT_SEEN = " [source_not_seen]"
#: the same for one that was opened and answered that there is no page: plain words for every version
_MISSING = re.compile(r" \(HTTP (?:404|410)\)$")
#: setting, with the number of the entry of the audit log: ``{items, was, was_sources?}``
WAS = "note_was:"
_WAS = 300                      # characters of the old text that are kept
_LINE, _LINES = 520, 20         # and of its sources: 500 characters each, and the mark
_ADDRESS = re.compile(r"(?i)https?://|^(?://)?[\w-]+(?:\.[\w-]+)+(?:[:/?#]\S*)?(?: \[source_not_seen\]"
                      r"| \(HTTP 4\d\d\))?$")


class NotYours(LookupError):
    """No such note, or somebody else's: the answer is the same for both."""


def not_seen(text: str) -> list[str]:
    return [line.removesuffix(NOT_SEEN) for line in text.split("\n")[1:] if line.endswith(NOT_SEEN)]


def missing(status: int) -> str:
    return f" (HTTP {status})"


def without_marks(text: str) -> str:
    return "\n".join(_MISSING.sub("", line.removesuffix(NOT_SEEN)) for line in text.split("\n"))


def _own(c: sqlite3.Connection, note_id: int, actor: str) -> dict[str, Any]:
    row = c.execute("SELECT * FROM notes WHERE id = ? AND actor = ?", (note_id, actor)).fetchone()
    if row is None:
        raise NotYours(f"no note {note_id} of yours in this case: only your own notes can be changed")
    return dict(row)


def _keep(store: Store, c: sqlite3.Connection, actor: str, action: str, old: dict[str, Any],
          new: dict[str, Any], now_about: str) -> None:
    """The entry of the audit log, and beside it the beginning of the old text with the lines below it that
    name an address. Identity and payment numbers are starred out (a hash of a number can be guessed)."""
    text = mask_sensitive(old["text"])
    named = [x[:_LINE] for x in text.split("\n")[1:] if _ADDRESS.search(x)]
    row = audit.append(c, actor, action, {
        "id": old["id"], "entity_id": mask_sensitive(old["entity_id"]), "was_chars": len(text),
        "was_sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(), **new})
    store.set_settings({f"{WAS}{row['seq']}": {
        "items": sorted({old["entity_id"], now_about}), "was": text[:_WAS],
        **({"was_sources": named[:_LINES]} if named else {})}})


def _well_formed(v: Any) -> bool:
    return isinstance(v, dict) and isinstance(v.get("was"), str) and all(
        isinstance(v.get(k, []), list) and all(isinstance(x, str) for x in v.get(k, []))
        for k in ("items", "was_sources"))


def imported_text(v: Any) -> dict[str, Any] | None:
    """One of an archive, cut to our size; None in another form."""
    if not _well_formed(v):
        return None
    return {"items": [x[:4300] for x in v.get("items", [])[:2]], "was": v["was"][:_WAS],
            **({"was_sources": [x[:_LINE] for x in v["was_sources"][:_LINES]]} if "was_sources" in v else {})}


def old_texts(store: Store) -> dict[int, dict[str, Any]]:
    """Number of the entry of the audit log -> ``{was, was_sources?}``."""
    rows = store._q("SELECT key, value_json FROM settings WHERE instr(key, ?) = 1", (WAS,))
    return {int(n): {k: v[k] for k in ("was", "was_sources") if k in v} for key, value in rows
            if (n := key.removeprefix(WAS)).isdecimal() and _well_formed(v := json.loads(value))}


def forget(c: sqlite3.Connection, entity_id: str) -> None:
    """The item was removed: so go the texts that were about it."""
    c.executemany("DELETE FROM settings WHERE key = ?", [
        (key,) for key, value in c.execute(
            "SELECT key, value_json FROM settings WHERE instr(key, ?) = 1", (WAS,)).fetchall()
        if entity_id in json.loads(value).get("items", ())])


def add(store: Store, entity_id: str, text: str, actor: str) -> int:
    with store.tx():
        note = store.add_note(entity_id, text, actor)
        store.audit_append(actor, "note.add", {"entity_id": mask_sensitive(entity_id), "chars": len(text)})
    return note


def replace(store: Store, note_id: int, entity_id: str, text: str, actor: str) -> None:
    with store.tx() as c:
        old = _own(c, note_id, actor)
        c.execute("UPDATE notes SET entity_id = ?, text = ?, ts = ? WHERE id = ?",
                  (entity_id, text, time.time(), note_id))
        moved = {"now_about": mask_sensitive(entity_id)} if entity_id != old["entity_id"] else {}
        _keep(store, c, actor, "note.replace", old, {**moved, "chars": len(text)}, entity_id)


def withdraw(store: Store, note_id: int, actor: str) -> str:
    """The id of the item that it was about."""
    with store.tx() as c:
        old = _own(c, note_id, actor)
        store.keep_note_numbers()
        c.execute("DELETE FROM notes WHERE id = ?", (note_id,))
        _keep(store, c, actor, "note.withdraw", old, {}, old["entity_id"])
    return str(old["entity_id"])
