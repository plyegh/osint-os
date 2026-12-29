"""Notes that an AI wrote with the tool ``record``: ``[<certainty>] <text>``, then one line for each source.

An AI may correct or take back what it wrote itself, never a note of anybody else. A corrected note is
changed in its place, one taken back is deleted, so that findings, leads and reports go by what holds now.
What it said before is in the audit log.
"""
from __future__ import annotations

import hashlib
import re
import time
from typing import TYPE_CHECKING, Any

from .detect import mask_sensitive

if TYPE_CHECKING:
    import sqlite3

    from .store import Store

#: at the end of the line of a source: nobody had opened or seen this address in the case when it was named
NOT_SEEN = " [source_not_seen]"
#: the same for one that was opened and answered that there is no page: plain words for every version
_MISSING = re.compile(r" \(HTTP (?:404|410)\)$")
_WAS = 300                      # characters of the old text in the audit log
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


def _said(old: dict[str, Any]) -> dict[str, Any]:
    """What the audit log keeps of a text: its beginning, the lines below it that name an address, its length
    and its SHA-256, all with identity and payment numbers starred out (a hash of a number can be guessed)."""
    text = mask_sensitive(old["text"])
    named = [x[:_LINE] for x in text.split("\n")[1:] if _ADDRESS.search(x)]
    return {"id": old["id"], "entity_id": mask_sensitive(old["entity_id"]), "was": text[:_WAS],
            "was_chars": len(text), "was_sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(),
            **({"was_sources": named[:_LINES]} if named else {})}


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
        store.audit_append(actor, "note.replace", {**_said(old), **moved, "chars": len(text)})


def withdraw(store: Store, note_id: int, actor: str) -> str:
    """The id of the item that it was about."""
    with store.tx() as c:
        old = _own(c, note_id, actor)
        store.keep_note_numbers()
        c.execute("DELETE FROM notes WHERE id = ?", (note_id,))
        store.audit_append(actor, "note.withdraw", _said(old))
    return str(old["entity_id"])
