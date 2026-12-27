"""No path of this computer in what an AI gets (docs/releases/1.0.0.md, S2).

The folder of a file often has the name of a person or a matter: ``/home/kim/divorce of Anna Muster/a.txt``.
The name of the file stays, as in reports; the folders before it go, at any depth and in any text.
"""
from __future__ import annotations

import logging
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

# A folder can have spaces in its name; one before the "/" means that another path begins there.
_FOLDERS = r"(?:[^/\n\"'<>|:;]{0,254}[^/\s\"'<>|:;]/)*"
_ONE_NAME = re.compile(r"[^/\n\"'<>|:;]{0,255}")
_WEB = r"(?P<web>https?://[^\s\"'<>]+)"          # the path of a web address is none of this computer
_PLACES = (rf"\bfile:/{{1,3}}{_FOLDERS}"
           rf"|(?<![\w.:/-])(?:~|/(?:home|Users|root|media|mnt|tmp|run|var/tmp))/{_FOLDERS}")
# lengths our own code cuts texts to: there the end can be half the name of a folder
_CUT_AT = frozenset({200, 300, 500, 1000, 2000, 4000, 4096})


def _roots(case: Any) -> set[str]:
    """The folders that this case knows: its own, and those of the files that were examined."""
    known = {case.path, case.path.parent}
    for type_ in ("file", "image"):
        known |= {Path(p).parent for e in case.entities(type=type_, limit=1_000_000)
                  if isinstance(p := e["attrs"].get("path"), str) and p.startswith("/")}
    known |= {Path(r["input"]).parent for r in case.store.runs() if r["input"].startswith("/")}
    return {str(p) for p in known if len(p.parts) > 1}


def hider(case: Any = None) -> Callable[[Any], Any]:
    """A function that takes the local paths out of a value: ``path`` in every dict, folders in every text."""
    roots = {str(Path.home())}
    if case is not None:
        try:
            roots |= _roots(case)
        except Exception as e:  # noqa: BLE001 - a damaged case: the places every system has are still known
            log.warning("folders of the case not readable: %s", type(e).__name__)
    own = "|".join(map(re.escape, sorted(roots, key=len, reverse=True)))
    rx = re.compile(rf"{_WEB}|(?<![\w.:/-])(?:{own})(?:/{_FOLDERS}|(?![\w-]))|{_PLACES}")

    def text(s: str) -> str:
        if "/" not in s:
            return s
        out, at = [], 0
        for m in rx.finditer(s):
            if m["web"]:
                continue
            out.append(s[at:m.start()])
            at = m.end()
            if len(s.removesuffix("…")) in _CUT_AT and _ONE_NAME.fullmatch(s, at):
                return "".join(out) + "…"
        return "".join(out) + s[at:]

    def hide(v: Any) -> Any:
        if isinstance(v, str):
            return text(v)
        if isinstance(v, dict):
            return {text(k) if isinstance(k, str) else k: hide(x) for k, x in v.items() if k != "path"}
        return [hide(x) for x in v] if isinstance(v, list | tuple | set | frozenset) else v
    return hide
