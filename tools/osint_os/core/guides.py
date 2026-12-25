"""Guides: what to do next, step by step (contract G1, docs/releases/0.7.0.md).

Data that ships with the app (``osint_os/guides/<id>.json``), never fetched. A guide runs nothing: an action
only names the place in Studio, or the command, that fits the step. A guide that does not pass the strict
check is left out at run time and fails the tests. The ticks of a case live in one row of its settings; an
import does not take that row over (``core/importer.py`` keeps a closed list of keys).
"""
from __future__ import annotations

import copy
import functools
import json
import logging
import re
import time
from collections.abc import Set
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import audit
from .entities import ENTITY_TYPES

if TYPE_CHECKING:
    from .case import Case

log = logging.getLogger(__name__)
DIR = Path(__file__).resolve().parent.parent / "guides"
# in the order of the list; each one is the file <id>.json
IDS = ("photo-place", "missing-person", "username", "company", "website", "phishing", "contact", "crypto",
       "video-claim", "transport")
LANGS = ("en", "ko")
SETTING = "guides"
ACTORS = frozenset({"cli", "gui"})                  # ticks are the investigator's, never an AI client's
MAX_FILE = 64_000
MAX_TITLE, MAX_TEXT, MAX_QUERY = 80, 900, 60
_ID = re.compile(r"[a-z][a-z0-9-]{0,39}")
# kind -> (required keys, optional keys)
ACTIONS: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "add_file": (frozenset(), frozenset()),
    "run": (frozenset({"type"}), frozenset({"modules"})),
    "tools": (frozenset({"group"}), frozenset({"q"})),
    "findings": (frozenset(), frozenset()),
    "note": (frozenset(), frozenset()),
    "report": (frozenset(), frozenset()),
}


# ---------------------------------------------------------------- the strict check
def _keys(d: Any, need: Set[str], may: Set[str], where: str) -> dict[str, Any]:
    if not isinstance(d, dict):
        raise ValueError(f"{where}: an object is needed")
    if missing := need - d.keys():
        raise ValueError(f"{where}: missing {sorted(missing)}")
    if unknown := d.keys() - need - may:
        raise ValueError(f"{where}: unknown {sorted(unknown)}")
    return d


def _line(v: Any, limit: int, where: str) -> str:
    if not isinstance(v, str) or not v or v != v.strip() or len(v) > limit or not v.isprintable():
        raise ValueError(f"{where}: one line of 1 to {limit} characters is needed")
    return v


def _text(d: Any, limit: int, where: str) -> None:
    _keys(d, set(LANGS), set(), where)
    for lang in LANGS:
        _line(d[lang], limit, f"{where}.{lang}")


def _type(v: Any, where: str) -> str:
    if not isinstance(v, str) or v not in ENTITY_TYPES:
        raise ValueError(f"{where}: unknown type {v!r}")
    return v


def _action(a: Any, where: str) -> None:
    kind = a.get("kind") if isinstance(a, dict) else None
    if not isinstance(kind, str) or kind not in ACTIONS:
        raise ValueError(f"{where}: unknown action {kind!r}")
    need, may = ACTIONS[kind]
    _keys(a, need | {"kind"}, may, where)
    if kind == "run":
        type_ = _type(a["type"], where)
        if "modules" in a:
            _modules(a["modules"], type_, where)
    elif kind == "tools":
        from ..catalog.groups import GROUPS
        if a["group"] not in GROUPS:
            raise ValueError(f"{where}: unknown group {a['group']!r}")
        if "q" in a:
            _line(a["q"], MAX_QUERY, f"{where}.q")


def _modules(names: Any, type_: str, where: str) -> None:
    from ..modules import REGISTRY  # late: loads every module

    if not isinstance(names, list) or not names or any(not isinstance(n, str) for n in names):
        raise ValueError(f"{where}: modules must be a list of names")
    for n in names:
        cls = REGISTRY.get(n)
        if cls is None:
            raise ValueError(f"{where}: unknown module {n!r}")
        if type_ not in cls.input_types:
            raise ValueError(f"{where}: {n} does not take the type {type_}")
        if cls.level == "active":
            raise ValueError(f"{where}: {n} is active; a guide never leads there")


def check(guide: Any, guide_id: str) -> dict[str, Any]:
    """``guide`` when it fits the contract, else ValueError with the place of the first fault."""
    g = _keys(guide, {"id", "title", "about", "start_types", "steps"}, {"warning"}, guide_id)
    if g["id"] != guide_id or not _ID.fullmatch(guide_id):
        raise ValueError(f"{guide_id}: the id does not fit the file name")
    _text(g["title"], MAX_TITLE, f"{guide_id}.title")
    _text(g["about"], MAX_TEXT, f"{guide_id}.about")
    if "warning" in g:
        _text(g["warning"], MAX_TEXT, f"{guide_id}.warning")
    if not isinstance(g["start_types"], list) or not g["start_types"]:
        raise ValueError(f"{guide_id}.start_types: a list of types is needed")
    for t in g["start_types"]:
        _type(t, f"{guide_id}.start_types")
    if not isinstance(g["steps"], list) or not g["steps"]:
        raise ValueError(f"{guide_id}.steps: a list of steps is needed")
    seen: set[str] = set()
    for i, s in enumerate(g["steps"], 1):
        where = f"{guide_id}.steps[{i}]"
        _keys(s, {"id", "title", "help"}, {"action"}, where)
        if not isinstance(s["id"], str) or not _ID.fullmatch(s["id"]) or s["id"] in seen:
            raise ValueError(f"{where}: bad or repeated id {s['id']!r}")
        seen.add(s["id"])
        _text(s["title"], MAX_TITLE, f"{where}.title")
        _text(s["help"], MAX_TEXT, f"{where}.help")
        if "action" in s:
            _action(s["action"], f"{where}.action")
    return g


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    d = dict(pairs)
    if len(d) != len(pairs):
        raise ValueError("a key is there twice")
    return d


def read(path: Path) -> dict[str, Any]:
    with path.open("rb") as fh:
        raw = fh.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise ValueError(f"{path.name}: larger than {MAX_FILE} bytes")
    return check(json.loads(raw.decode("utf-8"), object_pairs_hook=_once), path.stem)


@functools.cache
def _loaded() -> dict[str, dict[str, Any]]:
    good: dict[str, dict[str, Any]] = {}
    for gid in IDS:
        try:
            good[gid] = read(DIR / f"{gid}.json")
        except (OSError, ValueError, RecursionError) as e:
            log.warning("guide %s left out: %s", gid, e)
    return good


# ---------------------------------------------------------------- reading
def load() -> list[dict[str, Any]]:
    """Every guide that passes the check, both languages, in the order of the list."""
    return copy.deepcopy(list(_loaded().values()))


def get(guide_id: str) -> dict[str, Any]:
    """LookupError for an id that is not there."""
    g = _loaded().get(guide_id)
    if g is None:
        raise LookupError(f"no guide {str(guide_id)[:40]!r}")
    return copy.deepcopy(g)


def localized(guide: dict[str, Any], lang: str) -> dict[str, Any]:
    """The guide with one language; ``warning`` and ``action`` are None where there is none."""
    if lang not in LANGS:
        raise ValueError(f"unknown language {str(lang)[:20]!r} (en|ko)")
    return {"id": guide["id"], "title": guide["title"][lang], "about": guide["about"][lang],
            "warning": guide["warning"][lang] if "warning" in guide else None,
            "start_types": list(guide["start_types"]),
            "steps": [{"id": s["id"], "title": s["title"][lang], "help": s["help"][lang],
                       "action": s.get("action")} for s in guide["steps"]]}


# ---------------------------------------------------------------- progress of a case
def _clean(raw: Any) -> dict[str, dict[str, dict[str, Any]]]:
    """What is known and well formed in the stored row; the rest is dropped."""
    out: dict[str, dict[str, dict[str, Any]]] = {}
    if not isinstance(raw, dict):
        return out
    for gid, guide in _loaded().items():
        steps = raw.get(gid)
        if not isinstance(steps, dict):
            continue
        for s in guide["steps"]:
            tick = steps.get(s["id"])
            if not isinstance(tick, dict) or not isinstance(tick.get("done"), bool):
                continue
            ts = tick.get("ts")
            if isinstance(ts, bool) or not isinstance(ts, int | float) or not 0 <= ts < 1e11:
                ts = 0.0                    # the tick counts, its time is not known
            out.setdefault(gid, {})[s["id"]] = {"done": tick["done"], "ts": float(ts)}
    return out


def _stored(rows: list[Any]) -> dict[str, dict[str, dict[str, Any]]]:
    try:
        return _clean(json.loads(rows[0][0])) if rows else {}
    except (ValueError, TypeError, RecursionError):
        return {}


_SELECT = "SELECT value_json FROM settings WHERE key = ?"


def all_progress(case: Case) -> dict[str, dict[str, dict[str, Any]]]:
    """``{guide: {step: {done, ts}}}``, only what was ever ticked."""
    return _stored(case.store._q(_SELECT, (SETTING,)))


def progress(case: Case, guide_id: str) -> dict[str, dict[str, Any]]:
    get(guide_id)
    return all_progress(case).get(guide_id, {})


def set_step(case: Case, guide_id: str, step: str, done: bool, actor: str) -> None:
    """The investigator ticks a step or takes the tick back; audited. LookupError for an unknown id."""
    if not isinstance(done, bool):
        raise TypeError("done must be true or false")
    if not any(s["id"] == step for s in get(guide_id)["steps"]):
        raise LookupError(f"no step {str(step)[:40]!r} in the guide {guide_id}")
    params = {"guide": guide_id, "step": step, "done": done}
    if actor not in ACTORS:
        case.audit_event(str(actor), "guide.step", params, "denied: actor")
        raise PermissionError(f"actor {str(actor)[:40]!r} may not tick steps of a guide (only cli/gui)")
    with case.store.tx() as c:          # read and written in one go: the CLI and Studio may both tick
        ticks = _stored(c.execute(_SELECT, (SETTING,)).fetchall())
        mine = ticks.setdefault(guide_id, {})
        if mine.get(step, {}).get("done", False) == done:
            return
        mine[step] = {"done": done, "ts": time.time()}
        c.execute("INSERT INTO settings(key, value_json) VALUES (?, ?) ON CONFLICT(key)"
                  " DO UPDATE SET value_json = excluded.value_json", (SETTING, json.dumps(ticks)))
        audit.append(c, actor, "guide.step", params)
