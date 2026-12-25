"""Lists a module cuts to a limit. Whoever cuts one says so here (``as_list`` and ``first`` of the modules
do it on their own), and the runtime tells the user with a ``partial`` note: a watch would otherwise call
an entry that was pushed over the limit "removed" although the source still has it."""
from __future__ import annotations

from collections.abc import Sized
from contextvars import ContextVar

Cut = tuple[int, tuple[str, ...]]       # the limit, what was cut (``LogEvent.about``)
_cuts: ContextVar[list[Cut] | None] = ContextVar("osint_cuts", default=None)


def begin() -> list[Cut]:
    """Start counting for the module that runs in the current task; the list fills with the limits."""
    mine: list[Cut] = []
    _cuts.set(mine)
    return mine


def note(items: Sized, cap: int, about: tuple[str, ...] = ()) -> None:
    mine = _cuts.get()
    if mine is not None and len(items) > cap:
        mine.append((cap, about))


def about(mine: list[Cut]) -> tuple[str, ...]:
    """Everything that was cut; () when one of them has no name."""
    return tuple(sorted({n for _, names in mine for n in names})) if all(names for _, names in mine) else ()


def message(mine: list[Cut]) -> str:
    shown = ", ".join(map(str, sorted({cap for cap, _ in mine})[:5]))
    return f"a list in the answer was longer than what is kept ({shown}); the rest is in the evidence only"
