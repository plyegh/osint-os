"""What goes into a report (contract G3): ``{title, author, summary, sections[], appendix[], mask[]}``.

The draft of a case is such a set, kept in the case settings. It is part of the investigator's own work:
an import does not take it over (core/importer.py).
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .store import Store

KEY = "report"                  # the row of the case settings table
SECTIONS = ("summary", "findings", "unchecked", "notes", "changes", "evidence", "method")
APPENDICES = ("values", "log")
MASKS = ("phones", "emails", "names")
MAX_AUTHOR = 120
MAX_SUMMARY = 100_000
_LISTS = {"sections": SECTIONS, "appendix": APPENDICES, "mask": MASKS}


def default() -> dict[str, Any]:
    return {"title": "", "author": "", "summary": "", "sections": list(SECTIONS), "appendix": [], "mask": []}


def clean(options: Mapping[str, Any]) -> dict[str, Any]:
    """The given keys only, checked; lists in the order of the report. ValueError for anything unknown."""
    from .case import clean_title
    out: dict[str, Any] = {}
    if not isinstance(options, Mapping):
        raise ValueError("the options of a report are a set of named values")
    for key, v in options.items():
        if key in _LISTS:
            if isinstance(v, str) or not isinstance(v, list | tuple):
                raise ValueError(f"{key} must be a list")
            unknown = [str(x)[:40] for x in v if x not in _LISTS[key]]
            if unknown:
                raise ValueError(f"unknown {key}: {', '.join(unknown[:5])} (known: {', '.join(_LISTS[key])})")
            out[key] = [x for x in _LISTS[key] if x in v]
        elif key not in ("title", "author", "summary"):
            raise ValueError(f"unknown report option {str(key)[:40]!r}")
        elif not isinstance(v, str):
            raise ValueError(f"{key} must be a text")
        elif key == "summary":
            if len(v) > MAX_SUMMARY:
                raise ValueError(f"the summary is longer than {MAX_SUMMARY} characters")
            v.encode("utf-8")       # a lone surrogate could not be written (UnicodeEncodeError: ValueError)
            out[key] = v.replace("\r\n", "\n").replace("\r", "\n").replace("\0", "")
        else:
            v.encode("utf-8")
            out[key] = clean_title(v)       # one line, at most 120 characters
    return out


def draft(store: Store) -> dict[str, Any]:
    """The saved draft; what was never set has its default."""
    saved = store.settings().get(KEY)
    return {**default(), **(clean(saved) if isinstance(saved, dict) else {})}


def merged(store: Store, options: Mapping[str, Any] | None) -> dict[str, Any]:
    """``options`` over the draft: a key that is left out keeps its value there. So a caller that knows
    nothing of ``mask`` does not write in full what the investigator wanted hidden."""
    return {**draft(store), **({} if options is None else clean(options))}


def save(store: Store, options: Mapping[str, Any]) -> dict[str, Any]:
    new = merged(store, options)
    store.set_settings({KEY: new})
    return new
