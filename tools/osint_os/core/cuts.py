"""Lists a module cuts to a limit. Whoever cuts one says so here (``as_list`` and ``first`` of the modules
do it on their own), and the runtime tells the user with a ``partial`` note: a watch would otherwise call
an entry that was pushed over the limit "removed" although the source still has it."""
from __future__ import annotations

from collections.abc import Sized
from contextvars import ContextVar

_cuts: ContextVar[list[int] | None] = ContextVar("osint_cuts", default=None)


def begin() -> list[int]:
    """Start counting for the module that runs in the current task; the list fills with the limits."""
    mine: list[int] = []
    _cuts.set(mine)
    return mine


def note(items: Sized, cap: int) -> None:
    mine = _cuts.get()
    if mine is not None and len(items) > cap:
        mine.append(cap)


def message(mine: list[int]) -> str:
    shown = ", ".join(map(str, sorted(set(mine))[:5]))
    return f"a list in the answer was longer than what is kept ({shown}); the rest is in the evidence only"
