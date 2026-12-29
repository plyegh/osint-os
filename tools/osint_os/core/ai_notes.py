"""Notes that an AI wrote with the tool ``record``: ``[<certainty>] <text>``, then one line for each source.

An AI may correct or take back what it wrote itself, never a note of anybody else. A corrected note is
changed in its place, one taken back is deleted, so that findings, leads and reports go by what holds now.
What it said before is in the audit log.
"""
from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from .detect import mask_sensitive

if TYPE_CHECKING:
    import sqlite3

    from .store import Store

#: at the end of the line of a source: nobody had opened or seen this address in the case when it was named
NOT_SEEN = " [source_not_seen]"
_WAS = 300                      # characters of the old text in the audit log


class NotYours(LookupError):
    """No such note, or somebody else's: the answer is the same for both."""


def not_seen(text: str) -> list[str]:
    return [line.removesuffix(NOT_SEEN) for line in text.split("\n")[1:] if line.endswith(NOT_SEEN)]


def without_marks(text: str) -> str:
    return "\n".join(line.removesuffix(NOT_SEEN) for line in text.split("\n"))


def _own(c: sqlite3.Connection, note_id: int, actor: str) -> dict[str, Any]:
    row = c.execute("SELECT * FROM notes WHERE id = ? AND actor = ?", (note_id, actor)).fetchone()
    if row is None:
        raise NotYours(f"no note {note_id} of yours in this case: only your own notes can be changed")
    return dict(row)


def _said(old: dict[str, Any]) -> dict[str, Any]:
    return {"id": old["id"], "entity_id": mask_sensitive(old["entity_id"]),
            "was": mask_sensitive(old["text"])[:_WAS]}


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
        c.execute("DELETE FROM notes WHERE id = ?", (note_id,))
        store.audit_append(actor, "note.withdraw", _said(old))
    return str(old["entity_id"])
