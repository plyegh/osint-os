"""Watches (docs/releases/0.6.0.md, E1 and E2): look again at an entity and say what is different.

A watch keeps, for each of its modules, what the module itself gave the last time (its baseline), not the
merged entity of the case. Only what the module really knows is compared, and only that replaces the
baseline: a module that failed or was skipped says nothing, and one that saw a part names what is incomplete
(``LogEvent.about``), which is left out. An offline resolver or a blocked page also looks like an answer with
nothing in it: only the second one in a row is believed, whatever failed in between. The same holds for one
address of a pool that DNS shows in turns (``Module.rotating``). Of a large pool only another network is said.
Everything compared here comes from outside and is untrusted: sizes are capped, nothing is interpreted.
"""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
import shutil
import sqlite3
import subprocess  # nosec B404 - argv lists only
import time
from collections import Counter
from collections.abc import AsyncIterator, Callable, Iterator, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import audit
from .entities import Entity, Relation
from .errors import CaseNotFound
from .module import Module, RunEvent
from .store import Store, merge_attrs, why

if TYPE_CHECKING:
    from .case import Case

EVERY = {"manual": None, "daily": 20 * 3600.0, "weekly": 6.5 * 86400}     # the timer has a random delay
HUMANS = frozenset({"cli", "gui"})
MAX_WATCHES = 200           # per case
MAX_CHANGES = 2000          # kept per check, what is gone first
MAX_KEPT = 10_000           # changes kept per watch
MAX_ITEMS = 50_000          # entries of a baseline, per watch and module
MAX_ATTRS = 500             # compared one by one per entity
LEAF, SHOWN, TEXT = 16_000, 1000, 300     # characters: compared value, value in ``changes``, reason
LOCK = ".watch.lock"        # in the folder of the cases; no case can have this name
UNIT = "osint-watch.timer"
TIMER = "/usr/lib/osint-os/watch-timer"     # on|off|status; all that Studio's AppArmor profile allows
AUTO_WARNING = (
    "Repeated requests tell the sources what is being watched. In ALL cases the watches with "
    "--every daily or weekly are checked. The network mode that is active at that moment is used, not the "
    "one of now: with a normal connection the sources see your IP address. It usually runs between midnight "
    "and 3 am, or after the computer is next started.")
_NEVER = frozenset({"evidence", "text_evidence"})   # name a file of this one run
# warnings that do not mean that something is missing from the answer
_COMPLETE = frozenset({"list_outdated", "list_unsupported"})
NO_ANSWER = frozenset({"offline", "timeout", "rate_limited"})
EMPTY = "empty_answer"      # a source that gave something before gives nothing at all, for the first time
WHOLE = "*"                 # among the holes of an answer: it is not known what is missing
POOL = 3                    # checks in which an address that was called gone had come back, or in which there
                            # were never-seen ones for the second time in a row: they take turns
_NO_ID = "\t"               # joins the parts of a relation; entity ids never hold a tab


class Given:
    """What each module gave in one run (filled by the runtime)."""

    def __init__(self) -> None:
        self.items: dict[str, dict[str, dict[str, Any]]] = {}
        self.rejected: set[str] = set()     # a finding could not be stored: the answer has a hole
        self.about: dict[str, int] = {}     # goes into the record of the run
        self.error = ""                     # the comparison could not be stored
        self.holes: dict[str, tuple[dict[str, str], set[str]]] = {}     # module -> (why, what is incomplete)

    def note(self, module: str, level: str, message: str, code: str, about: tuple[str, ...]) -> None:
        if _incomplete(level, code):
            _, names = self.holes.setdefault(module, (_reason(code or "partial", message), set()))
            names |= set(about) or {WHOLE}

    def entity(self, module: str, entity_id: str, attrs: Mapping[str, Any]) -> None:
        mine = self.items.setdefault(module, {})
        mine[entity_id] = merge_attrs(mine[entity_id], dict(attrs)) if entity_id in mine else dict(attrs)

    def relation(self, module: str, r: Relation) -> None:
        self.items.setdefault(module, {}).setdefault(_NO_ID.join((r.src, r.kind, r.dst)), {})


def _incomplete(level: Any, code: Any) -> bool:
    """Something is missing from the answer: every warning means that unless it is known to be harmless."""
    return code == "partial" or (level in ("warning", "error") and code not in _COMPLETE)


# --------------------------------------------------------------------------- comparing
def _canon(v: Any) -> str:
    return json.dumps(v, sort_keys=True, ensure_ascii=True, default=str)


def _leaf(v: Any) -> Any:
    text = _canon(v)
    if len(text) > LEAF:
        return {"sha256": hashlib.sha256(text.encode()).hexdigest(), "text": text[:SHOWN]}
    return json.loads(text, parse_constant=str)         # NaN is never equal to itself


def flatten(attrs: Mapping[str, Any], volatile: tuple[str, ...] = ()) -> dict[str, Any]:
    """``{"rdap.status": [...], ...}`` without volatile and empty values; the order in a list is ignored."""
    if "*" in volatile:
        return {}

    def clean(v: Any, path: str) -> Any:
        if isinstance(v, dict):
            subs = ((str(k), f"{path}.{k}" if path else str(k), x) for k, x in v.items())
            return {k: clean(x, sub) for k, sub, x in subs if k not in _NEVER and sub not in volatile}
        if isinstance(v, (list, tuple)):
            return sorted((clean(x, path) for x in v),
                          key=lambda x: (0, x, "") if isinstance(x, int) else (1, 0, _canon(x)))
        return v

    out: dict[str, Any] = {}

    def walk(v: Any, path: str, depth: int) -> None:
        if isinstance(v, dict) and depth < 4:
            for k, x in v.items():
                walk(x, f"{path}.{k}" if path else k, depth + 1)
        elif v is not None and v != "" and v != [] and v != {}:
            out[path] = _leaf(v)

    whole = clean(attrs, "")
    walk(whole, "", 0)
    return out if len(out) <= MAX_ATTRS else {k: _leaf(v) for k, v in whole.items()}


def _shown(old: Any, new: Any) -> tuple[Any, Any]:
    """Both values, short enough to keep; of long ones the part that differs."""
    def fits(v: Any) -> bool:
        return len(_canon(v)) <= SHOWN
    if fits(old) and fits(new):
        return old, new
    if isinstance(old, list) and isinstance(new, list):
        a, b = {_canon(x) for x in old}, {_canon(x) for x in new}
        old, new = [x for x in old if _canon(x) not in b], [x for x in new if _canon(x) not in a]
    elif isinstance(old, str) and isinstance(new, str):
        start = max(0, len(os.path.commonprefix([old, new])) - 40)
        if start:                       # not in the middle of a word, when one begins near enough
            start = next((i for i in range(start, max(0, start - 100), -1) if old[i - 1].isspace()), start)
            old, new = "…" + old[start:], "…" + new[start:]

    def short(v: Any) -> Any:
        if fits(v):
            return v
        if isinstance(v, dict) and v.keys() == {"sha256", "text"}:
            return str(v["text"])[:SHOWN] + "…"
        # characters outside ASCII take up to 12 in the stored form
        return (v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, default=str))[:SHOWN] + "…"
    return short(old), short(new)


Change = tuple[str, str, str, Any, Any]         # kind, item, attr, old, new
Items = dict[str, dict[str, Any]]


def compare(old: Items, new: Items, input_id: str, *, history: bool = False) -> list[Change]:
    """Differences between two complete answers of one module. The watched entity itself is never added or
    removed, only changed. A relation of an entity that is itself new or gone is not said twice."""
    fresh = [k for k in new if k not in old and k != input_id]
    gone = [] if history else [k for k in old if k not in new and k != input_id]

    def told(items: list[str]) -> list[str]:
        names = set(items)
        return [k for k in items if not (_NO_ID in k and names & set(k.split(_NO_ID)[::2]))]

    out: list[Change] = [("added", k, "", None, None) for k in told(fresh)]
    for k in sorted({k for k in new if k in old} | {input_id}):
        a, b = old.get(k, {}), new.get(k, {})
        for attr in sorted(a.keys() | b.keys()):
            if a.get(attr) != b.get(attr) and not (history and attr not in b):
                out.append(("changed", k, attr, *_shown(a.get(attr), b.get(attr))))
    return out + [("removed", k, "", None, None) for k in told(gone)]


def _fill(items: Items, other: Items, holes: set[str], input_id: str) -> Items:
    """``items`` with everything that ``holes`` names taken from ``other``, so that it does not differ. An
    entity goes with the relations that tie it: it stays when one of them may still be there, and it is not
    new when all of them are in the hole."""
    if not holes:
        return items

    def kinds(of: Items) -> dict[str, set[str]]:
        out: dict[str, set[str]] = {}
        for k in of:
            if _NO_ID in k:
                src, kind, dst = k.split(_NO_ID)
                for e in (k, src, dst):
                    out.setdefault(e, set()).add(kind)
        out.pop(input_id, None)
        return out

    def hidden(attr: str) -> bool:
        return any(f"{attr}.".startswith(f"{h}.") or h.startswith(f"{attr}.") for h in holes)

    mine, theirs = kinds(items), kinds(other)
    out = {k: v for k, v in items.items() if k in other or not (mine.get(k) and mine[k] <= holes)}
    out |= {k: v for k, v in other.items() if k not in items and theirs.get(k, set()) & holes}
    for k in (out.keys() & other.keys()) | {input_id}:
        a, b = out.get(k, {}), other.get(k, {})
        if any(map(hidden, a.keys() | b.keys())):
            out[k] = {**{x: v for x, v in a.items() if not hidden(x)},
                      **{x: v for x, v in b.items() if hidden(x)}}
    return out


def _subject(item: str) -> str:
    src, *rest = item.split(_NO_ID)
    return f"{src} -{rest[0]}-> {rest[1]}" if rest else src


# --------------------------------------------------------------------------- the watches of a case
def _row(r: sqlite3.Row) -> dict[str, Any]:
    return {"id": r["id"], "entity_id": r["entity_id"], "modules": json.loads(r["modules_json"]),
            "every": r["every"], "created": r["created"], "last_run": r["last_run"],
            "last_run_id": r["last_run_id"], "unseen": r["unseen"],
            "not_checked": json.loads(r["not_checked_json"]), "waiting": json.loads(r["waiting_json"])}


def watches(store: Store, watch_id: int | None = None) -> list[dict[str, Any]]:
    rows = store._q("SELECT w.*, (SELECT COUNT(*) FROM changes c WHERE c.watch_id = w.id AND c.id > w.seen)"
                    " AS unseen, (SELECT json_group_array(item) FROM (SELECT DISTINCT item FROM watch_items i"
                    " WHERE i.watch_id = w.id AND i.missed = 1 AND instr(item, char(9)) = 0 ORDER BY item"
                    " LIMIT 100)) AS waiting_json FROM watches w"
                    " WHERE ?1 IS NULL OR w.id = ?1 ORDER BY w.id", (watch_id,))
    return [_row(r) for r in rows]


def get(store: Store, watch_id: int) -> dict[str, Any]:
    found = watches(store, watch_id)
    if not found:
        raise LookupError(f"no watch {watch_id} (see `osint watch list`)")
    return found[0]


def sources(store: Store, registry: Mapping[str, type[Module]], entity_id: str) -> list[dict[str, Any]]:
    """Every module that was ever run on the entity, and whether a watch repeats it by default: it does when
    the module gave something in any run, is passive and asks a source whose answer can change. ``part``: the
    newest answer was not complete, so a watch may not see everything."""
    ent = store.get_entity(entity_id)
    if ent is None:
        raise LookupError(f"no entity {entity_id!r}")
    found: set[str] = set()
    last: dict[str, tuple[str, str, bool]] = {}     # module -> (outcome, code, part) of the newest run
    for run in store.runs():
        for r in run["results"] if run["entity_id"] == entity_id else ():
            name = r.get("module")
            if not isinstance(name, str) or not name:
                continue                            # a case that was imported can hold such a row
            part = any(_incomplete(n.get("level"), n.get("code")) for n in r.get("notes") or [])
            last[name] = str(r.get("outcome", "")), str(r.get("code", "")), part
            if r.get("outcome") == "found":
                found.add(name)
    out = []
    for name, (outcome, code, part) in last.items():
        cls = registry.get(name)
        if cls is None:             # the case comes from another version
            out.append({"module": name, "resolves_target": False, "chosen": False, "part": False,
                        "why": "not_installed"})
            continue
        if ent["type"] not in cls.input_types:
            continue
        why = ("above_level" if cls.level != "passive"
               else "cannot_change" if "*" in cls.volatile_attrs or ent["type"] in ("file", "image")
               else "" if name in found
               else "not_connected" if outcome == "failed" and code in NO_ANSWER
               else "gave_nothing" if outcome == "nothing" else "not_checked")
        out.append({"module": name, "resolves_target": cls.resolves_target, "chosen": not why,
                    "part": part, "why": why})
    return sorted(out, key=lambda x: (not x["chosen"], x["module"]))


def default_modules(store: Store, entity: Mapping[str, Any],
                    registry: Mapping[str, type[Module]]) -> list[str]:
    asked = sources(store, registry, entity["id"])
    if names := [x["module"] for x in asked if x["chosen"]]:
        return names
    if any(x["why"] in ("cannot_change", "above_level") for x in asked):
        raise ValueError("none of the results so far come from a source that can change later and that a "
                         "watch may ask; name the modules, or run more of them first")
    raise ValueError("no source has given anything for this entity yet: run it first, or name the modules")


def add(store: Store, registry: Mapping[str, type[Module]], entity_id: str, modules: list[str] | None,
        every: str, actor: str) -> dict[str, Any]:
    """The same entity with the same modules is one watch: adding it again sets how often it is checked."""
    if actor not in HUMANS:
        raise PermissionError("only the investigator may add a watch")
    if every not in EVERY:
        raise ValueError(f"unknown interval {str(every)[:40]!r} (manual|daily|weekly)")
    ent = store.get_entity(entity_id)
    if ent is None:
        raise LookupError(f"no entity {entity_id!r}")
    if ent["type"] in ("file", "image"):
        raise ValueError("a file on this computer has no source that could change; it cannot be watched")
    names = sorted(set(modules or default_modules(store, ent, registry)))
    with store.tx() as c:
        have = c.execute("SELECT id FROM watches WHERE entity_id = ? AND modules_json = ?",
                         (entity_id, json.dumps(names))).fetchone()
        if not have:        # a watch of an imported case can name modules that this version does not have
            _may_watch(names, registry, ent["type"])
        if have:
            watch_id = int(have[0])
            c.execute("UPDATE watches SET every = ? WHERE id = ?", (every, watch_id))
        else:
            if c.execute("SELECT COUNT(*) FROM watches").fetchone()[0] >= MAX_WATCHES:
                raise ValueError(f"a case can have {MAX_WATCHES} watches at most")
            watch_id = int(c.execute(
                "INSERT INTO watches(entity_id, modules_json, every, created) VALUES (?,?,?,?)",
                (entity_id, json.dumps(names), every, time.time())).lastrowid or 0)
        audit.append(c, actor, "watch.add", {"watch_id": watch_id, "entity": entity_id, "modules": names,
                                             "every": every})
    return get(store, watch_id)


def _may_watch(names: list[str], registry: Mapping[str, type[Module]], type_: str) -> None:
    if unknown := [m for m in names if m not in registry]:
        raise LookupError(f"unknown module(s): {', '.join(unknown)}")
    if above := [m for m in names if registry[m].level != "passive"]:
        raise PermissionError(f"a watch is passive; not allowed: {', '.join(above)}")
    if misfits := [m for m in names if type_ not in registry[m].input_types]:
        raise ValueError(f"does not accept input of type {type_}: {', '.join(misfits)}")


def remove(store: Store, watch_id: int, actor: str) -> bool:
    """Its baseline goes, the changes it found stay: they are part of what the case knows."""
    if actor not in HUMANS:
        raise PermissionError("only the investigator may remove a watch")
    with store.tx() as c:
        if not c.execute("DELETE FROM watches WHERE id = ?", (watch_id,)).rowcount:
            return False
        audit.append(c, actor, "watch.remove", {"watch_id": watch_id})
    return True


def role_of(attrs: Mapping[str, Any]) -> str:
    """What a contact of a registration is: registrar, registrant, abuse ... (attribute of the relation)."""
    role = attrs.get("role")
    return role[:200] if isinstance(role, str) else ""


def _tie(store: Store, entity_id: str, subject: str, module: str) -> tuple[str, str]:
    """(kind, role) of the relation between the watched entity and what changed; the one the module gave
    first. Relations are never deleted, so this also works for what is gone."""
    rows = store._q("SELECT kind, attrs_json FROM relations WHERE (src = ?1 AND dst = ?2) OR (src = ?2 AND"
                    " dst = ?1) ORDER BY source != ?3, ts DESC, id LIMIT 1", (entity_id, subject, module))
    if not rows or entity_id == subject:
        return "", ""
    return rows[0]["kind"], role_of(json.loads(rows[0]["attrs_json"]))


def gone(store: Store) -> dict[str, dict[str, Any]]:
    """id of an entity or a relation -> {since, module, watch_id}: a watch saw it leave, and no source has
    shown it since the beginning of that check. An entity with a relation that is not marked is still
    current somewhere (a name server of two domains, of which one has dropped it): it has no mark.

    A clock can be set back or forward in between. What the watches say is taken in the order in which it was
    written down; times are only compared for what other runs have shown."""
    last: dict[str, sqlite3.Row] = {}
    back: dict[str, sqlite3.Row] = {}           # said to be new after it was said to be gone
    for r in store._q("SELECT c.kind, c.subject, c.ts, c.module, c.watch_id, c.entity_id, c.run_id,"
                      " COALESCE(r.started, c.ts) AS started, r.rowid AS run FROM changes c"
                      " LEFT JOIN runs r ON r.id = c.run_id WHERE c.kind != 'changed' ORDER BY c.id"):
        if r["kind"] == "removed":
            last[r["subject"]] = r
            back.pop(r["subject"], None)
        elif r["subject"] in last:
            back[r["subject"]] = r
    out: dict[str, dict[str, Any]] = {}
    if not last:
        return out
    runs = store._q("SELECT rowid AS run, started, COALESCE(finished, started) AS ended FROM runs")
    known: dict[tuple[int, str], set[str]] = {}

    def shows(r: sqlite3.Row, item: str) -> bool:
        """Is it in the newest answer that the watch and module of this change have?"""
        key = (r["watch_id"], r["module"])
        if key not in known:
            known[key] = {x[0] for x in store._q("SELECT item FROM watch_items WHERE watch_id = ? AND"
                                                 " module = ? AND missed < 2", key)}
        return item in known[key]

    def since(seen: float, r: sqlite3.Row) -> bool:
        if seen < r["started"]:
            return False
        # an earlier run whose clock was ahead has seen it, not a later one
        return r["run"] is None or not any(x["run"] < r["run"] and r["started"] < x["started"] <= seen
                                           <= x["ended"] for x in runs)

    def mark(id_: str, seen: float, r: sqlite3.Row | None, *ends: str) -> None:
        if r is None or since(seen, r):
            return
        item = _NO_ID.join(ends) or id_
        news = [back[s] for s in (r["subject"], id_, *ends[::2]) if s in back]
        if id_ in back or any(shows(x, item) for x in (r, *news)):
            return
        out[id_] = {"since": r["ts"], "module": r["module"], "watch_id": r["watch_id"]}

    current: set[str] = set()
    for x in store._q("SELECT id, src, kind, dst, ts FROM relations"):
        r = last.get(f"{x['src']} -{x['kind']}-> {x['dst']}")
        if r is None:       # the relations of something that went with it have no change of their own
            a, b = last.get(x["src"]), last.get(x["dst"])
            if a is not None and b is not None:
                r = a if (a["run_id"], a["module"]) == (b["run_id"], b["module"]) else None
            elif a is not None:
                r = a if x["dst"] == a["entity_id"] else None
            elif b is not None:
                r = b if x["src"] == b["entity_id"] else None
        mark(x["id"], x["ts"], r, x["src"], x["kind"], x["dst"])
        if x["id"] not in out:
            current |= {x["src"], x["dst"]}
    for e in store._q("SELECT id, last_seen FROM entities"):
        if e["id"] not in current:
            mark(e["id"], e["last_seen"], last.get(e["id"]))
    return out


def changes(store: Store, since: float = 0.0, watch_id: int | None = None,
            limit: int = 500) -> list[dict[str, Any]]:
    """``role``: kind of the relation that ties the subject to the watched entity, "" when there is none (it
    is the entity itself, or a relation). ``role_detail``: what a contact of a registration is."""
    rows = store._q("SELECT * FROM changes WHERE ts > ?1 AND (?2 IS NULL OR watch_id = ?2)"
                    " ORDER BY id DESC LIMIT ?3", (since, watch_id, max(0, min(int(limit), 1_000_000))))
    ties: dict[tuple[str, str, str], tuple[str, str]] = {}
    out = []
    for r in rows:
        key = (r["entity_id"], r["subject"], r["module"])
        if key not in ties:
            ties[key] = _tie(store, *key)
        out.append({"id": r["id"], "watch_id": r["watch_id"], "entity_id": r["entity_id"],
                    "run_id": r["run_id"], "ts": r["ts"], "module": r["module"], "kind": r["kind"],
                    "subject": r["subject"], "role": ties[key][0], "role_detail": ties[key][1],
                    "attr": r["attr"], "old": json.loads(r["old_json"]), "new": json.loads(r["new_json"])})
    return out


def mark_seen(store: Store, up_to: int, watch_id: int | None = None) -> None:
    """``unseen`` counts the changes after ``up_to`` (the id of the newest change that was shown)."""
    with store.tx() as c:
        c.execute("UPDATE watches SET seen = max(seen, ?1) WHERE ?2 IS NULL OR id = ?2", (up_to, watch_id))


# --------------------------------------------------------------------------- one check
def _reason(code: str, message: Any) -> dict[str, str]:
    return {"code": str(code)[:40], "message": str(message)[:TEXT]}


async def check(case: Case, watch_id: int, *, actor: str,
                run_id: str | None = None) -> AsyncIterator[RunEvent]:
    """A passive run of the watch. ``finished`` also carries ``changes`` (count), ``baseline`` (modules seen
    for the first time), ``not_checked`` and ``waiting`` (missing for the first time, see ``rotating``). A run
    that is stopped leaves the watch as it was."""
    if actor not in HUMANS | {"system"}:
        raise PermissionError("only the investigator may run a watch")
    store = case.store
    watch = get(store, watch_id)
    checks = store._q("SELECT checks FROM watches WHERE id = ?", (watch_id,))[0][0]
    d = store.get_entity(watch["entity_id"])
    if d is None:
        raise LookupError(f"no entity {watch['entity_id']!r}")
    runtime = case._runtime()
    names = [m for m in watch["modules"] if m in runtime.registry]
    if not names:
        raise LookupError("none of the modules of this watch exists in this version")
    ent = Entity(type=d["type"], value=d["value"], attrs={k: v for k, v in d["attrs"].items() if k != "path"},
                 sources=d["sources"], tags=d["tags"], first_seen=d["first_seen"], last_seen=d["last_seen"],
                 trust=d["trust"])
    given, started = Given(), time.time()
    given.about = {"watch_id": watch_id}
    done: dict[str, dict[str, Any]] = {}                # modules with a usable answer
    missed = {m: _reason("not_installed", "not part of this version") for m in watch["modules"]
              if m not in names}
    gen = runtime.run(ent, input_text=ent.id, modules=names, level_max="passive", actor=actor,
                      run_id=run_id, seed=False, given=given)
    async with contextlib.aclosing(gen):
        async for ev in gen:
            if ev.kind == "module_finished" and ev.data.get("outcome") in ("found", "nothing"):
                done[ev.module] = ev.data
            elif ev.kind == "module_finished":
                note = (ev.data.get("notes") or [{}])[0]
                missed[ev.module] = _reason(note.get("code") or "not_checked", note.get("message", ""))
            elif ev.kind == "module_error":
                missed[ev.module] = _reason(ev.data.get("code", "error"), ev.data.get("message", ""))
            elif ev.kind == "log" and ev.data.get("skipped"):
                missed[ev.module] = _reason(ev.data.get("code", ""), ev.data.get("reason", ""))
            elif ev.kind == "finished":
                try:
                    result = await store.write(_keep, store, runtime.registry, watch, checks, given, done,
                                               missed, ev.run_id, started, actor)
                except Exception as e:
                    given.error = why(e)
                    raise
                if left := result.pop("left_out"):
                    yield RunEvent(kind="log", run_id=ev.run_id, ts=time.time(), data={
                        "level": "warning", "code": "partial",
                        "message": f"{left} more changes are not listed (at most {MAX_CHANGES} per check)"})
                ev.data.update(result)
                given.about |= {"changes": result["changes"],
                                "not_checked": len({x["module"] for x in result["not_checked"]})}
            yield ev


def _keep(store: Store, registry: Mapping[str, type[Module]], watch: Mapping[str, Any], checks: int,
          given: Given, done: Mapping[str, Mapping[str, Any]], missed: dict[str, dict[str, str]],
          run_id: str, started: float, actor: str) -> dict[str, Any]:
    """Compare and store in one transaction: another check of the same watch sees all of it or nothing."""
    found: list[tuple[str, Change]] = []
    baseline: list[str] = []
    waiting: list[str] = []
    more: list[dict[str, str]] = []         # said besides the reasons in ``missed``
    answers = {m: {k: flatten(v, registry[m].volatile_attrs) for k, v in given.items.get(m, {}).items()}
               for m in done.keys() | given.items.keys()}
    with store.tx() as c:
        now = c.execute("SELECT checks FROM watches WHERE id = ?", (watch["id"],)).fetchone()
        overtaken = now is None or now[0] != checks
        for m in watch["modules"]:
            nothing = _nothing(answers.get(m, {}), watch["entity_id"])
            if not nothing and not overtaken:
                c.execute("UPDATE watch_modules SET empty = 0 WHERE watch_id = ? AND module = ?",
                          (watch["id"], m))
            if m not in done:
                missed.setdefault(m, _reason("blocked", "above the level of a watch"))
                continue
            if overtaken:       # the baseline is newer than the beginning of this check: which of the two
                                # answers is the older one is not known
                missed[m] = _reason("overtaken", "another check of this watch ended in the meantime")
                continue
            if len(answers[m]) > MAX_ITEMS:
                missed[m] = _reason("too_many_items", f"more than {MAX_ITEMS} entries, too many to compare")
                continue
            why, holes = given.holes.get(m, ({}, set()))
            if m in given.rejected:
                why = why or _reason("partial", "a part of the answer could not be stored")
                holes = {WHOLE}
            if holes:
                missed[m] = why
            sure = False
            if WHOLE in holes:
                if not registry[m].history:
                    continue
            elif nothing:
                sure = _was_empty(c, watch, m)
                if not sure and _gave(c, watch, m):
                    c.execute("UPDATE watch_modules SET empty = 1 WHERE watch_id = ? AND module = ?",
                              (watch["id"], m))
                    missed[m] = _reason(EMPTY, "gave nothing at all this time; it counts as gone if the next "
                                               "answer is empty too")
                    continue
            first, forgotten, pool = _update(c, watch, registry[m], answers[m], holes=holes, sure=sure,
                                             found=found, waiting=waiting)
            if pool:
                more.append({"module": m, **_reason("changing_pool", (
                    "it shows its addresses in turns: only one of another network is said, not that one is "
                    "gone"))})
            if first:
                baseline.append(m)
            if forgotten:
                more.append({"module": m, **_reason("too_many_items", (
                    f"{forgotten} of the oldest known entries were forgotten to make room (at most "
                    f"{MAX_ITEMS} are kept); they would count as new if they came back"))})
        kept, left = _choose(found)
        for m, n in left.items():
            more.append({"module": m, **_reason("too_many_changes", (
                f"{n.total()} more changes are not listed and will not be said again (at most {MAX_CHANGES} "
                f"per check): {', '.join(f'{n[k]} {k}' for k in _FIRST if n[k])}"))})
        ts = time.time()
        c.executemany(
            "INSERT INTO changes(watch_id, entity_id, run_id, ts, module, kind, subject, attr, old_json,"
            " new_json) VALUES (?,?,?,?,?,?,?,?,?,?)",
            [(watch["id"], watch["entity_id"], run_id, ts, m, kind, _subject(item), attr[:SHOWN],
              _canon(old), _canon(new)) for m, (kind, item, attr, old, new) in kept])
        dropped = max(0, c.execute("SELECT COUNT(*) FROM changes WHERE watch_id = ?",
                                   (watch["id"],)).fetchone()[0] - MAX_KEPT)
        if dropped:         # the oldest; what is gone stays longest, the marks of ``gone`` come from it
            c.execute("DELETE FROM changes WHERE id IN (SELECT id FROM changes WHERE watch_id = ?"
                      " ORDER BY kind = 'removed', id LIMIT ?)", (watch["id"], dropped))
            more.append({"module": kept[0][0], **_reason("too_many_changes", (
                f"the {dropped} oldest changes of this watch were dropped (at most {MAX_KEPT} are kept)"))})
        not_checked = [{"module": m, **missed[m]} for m in watch["modules"] if m in missed] + more
        if now is not None and not overtaken:
            c.execute("UPDATE watches SET checks = checks + 1, last_run = ?, last_run_id = ?,"
                      " not_checked_json = ? WHERE id = ?",
                      (started, run_id, _canon(not_checked), watch["id"]))
        audit.append(c, actor, "watch.check", {
            "watch_id": watch["id"], "run_id": run_id, "changes": len(kept), "baseline": baseline,
            **({"waiting": len(waiting)} if waiting else {}),
            "not_checked": sorted({x["module"] for x in not_checked}),
            **({"left_out": len(found) - len(kept)} if len(found) > len(kept) else {}),
            **({"old_changes_dropped": dropped} if dropped else {})})
    return {"changes": len(kept), "baseline": baseline, "not_checked": not_checked, "waiting": waiting,
            "left_out": len(found) - len(kept)}


_FIRST = {"removed": 0, "changed": 1, "added": 2}


def _choose(found: list[tuple[str, Change]]) -> tuple[list[tuple[str, Change]], dict[str, Counter[str]]]:
    """(what is kept, module -> kinds of what is not). A source can add as many names as it likes: they never
    push out what is gone or different."""
    order = sorted(range(len(found)), key=lambda i: (_FIRST[found[i][1][0]], i))
    left: dict[str, Counter[str]] = {}
    for i in order[MAX_CHANGES:]:
        left.setdefault(found[i][0], Counter())[found[i][1][0]] += 1
    return [found[i] for i in sorted(order[:MAX_CHANGES])], left


def _nothing(items: Items, input_id: str) -> bool:
    return not any(attrs or item != input_id for item, attrs in items.items())


def _gave(c: sqlite3.Connection, watch: Mapping[str, Any], module: str) -> bool:
    row = c.execute("SELECT 1 FROM watch_items WHERE watch_id = ? AND module = ? AND (item != ? OR"
                    " attrs_json != '{}') AND missed < 2 LIMIT 1",
                    (watch["id"], module, watch["entity_id"])).fetchone()
    return row is not None


def _was_empty(c: sqlite3.Connection, watch: Mapping[str, Any], module: str) -> bool:
    row = c.execute("SELECT empty FROM watch_modules WHERE watch_id = ? AND module = ?",
                    (watch["id"], module)).fetchone()
    return row is not None and bool(row[0])


def _rotates(item: str, types: frozenset[str], input_id: str) -> bool:
    ends = set(item.split(_NO_ID)[::2]) - {input_id}
    return any(e.partition(":")[0] in types for e in ends)


def _network(item: str, types: frozenset[str], input_id: str) -> str:
    """The larger block (/16, or /32 with IPv6) of an address that takes turns; "" when it is not one."""
    for e in item.split(_NO_ID)[::2]:
        type_, _, value = e.partition(":")
        if type_ == "ip" and type_ in types and e != input_id:
            with contextlib.suppress(ValueError):
                ip = ipaddress.ip_address(value)
                return str(ipaddress.ip_network((ip, 16 if ip.version == 4 else 32), strict=False))
    return ""


def _update(c: sqlite3.Connection, watch: Mapping[str, Any], cls: type[Module], new: Items, *,
            holes: set[str], sure: bool, found: list[tuple[str, Change]],
            waiting: list[str]) -> tuple[bool, int, bool]:
    """Compare with the baseline and bring it up to date; (this is the first one, entries forgotten, something
    is missing that a pool may show again). ``holes``: what this answer does not know. ``sure``: everything is
    gone for the second time in a row, nothing has to be waited for.

    ``watch_items.missed``: 1 = missing for the first time, 2 = was called gone, kept to know it again."""
    module, history, input_id = cls.name, cls.history, watch["entity_id"]
    key = (watch["id"], module)
    state = c.execute("SELECT holes_json, returned FROM watch_modules WHERE watch_id = ? AND module = ?",
                      key).fetchone()
    old: Items = {}
    missed: set[str] = set()
    left: set[str] = set()
    for item, attrs, n in c.execute("SELECT item, attrs_json, missed FROM watch_items WHERE watch_id = ? AND"
                                    " module = ? ORDER BY rowid", key):
        if n > 1:
            left.add(item)
            continue
        # what an older version still compared is not gone
        old[item] = {k: v for k, v in json.loads(attrs).items()
                     if not any(x == "*" or f"{k}.".startswith(f"{x}.") for x in cls.volatile_attrs)}
        if n:
            missed.add(item)

    def turns(item: str) -> bool:
        return _rotates(item, cls.rotating, input_id)

    def note_missed(items: list[str], n: int) -> None:
        c.executemany("UPDATE watch_items SET missed = ? WHERE watch_id = ? AND module = ? AND item = ?",
                      [(n, *key, k) for k in items])

    part, pool, wait = WHOLE in holes, False, set[str]()
    if state is None:
        c.execute("INSERT INTO watch_modules(watch_id, module, holes_json) VALUES (?,?,?)",
                  (*key, _canon(sorted(holes))))
        write = new
    elif part:                      # new things only; what is known already stays as it is
        found += [(module, d) for d in compare(old, new, input_id, history=history) if d[0] == "added"]
        write = {k: old.get(k, v) for k, v in new.items() if k not in old or k in missed}
    else:
        lacked, returned, shown = set(json.loads(state[0])), state[1], new
        new = _fill(new, old, holes, input_id)
        diff = compare(_fill(old, new, lacked - {WHOLE}, input_id), new, input_id, history=history)
        if WHOLE in lacked:         # the first look was incomplete: what it lacked is not new
            diff = [d for d in diff if d[0] != "added"]
        pool = returned >= POOL and not sure
        back, again = left & new.keys(), False
        if pool:
            seen = {_network(k, cls.rotating, input_id) for k in left | old.keys()} - {""}
            diff = [d for d in diff if not (d[0] == "added" and (
                d[1] in back or _network(d[1], cls.rotating, input_id) in seen))]
        if history:
            new = {k: {**old.get(k, {}), **v} for k, v in new.items()}
        else:
            away = [k for k in old if k not in new]
            took_turns = {k in missed for k in away if turns(k)}
            if len(took_turns) == 2 and any(turns(k) and k not in old and k not in left for k in new):
                again = True        # one answer after the other has other addresses
            wait = set() if sure else {k for k in away if turns(k) and (pool or k not in missed)}
            note_missed([k for k in away if k in wait], 0 if pool else 1)
            if not pool:
                waiting += [k for k in away if k in wait and _NO_ID not in k]
            diff = [d for d in diff if not (d[0] == "removed" and d[1] in wait)]
            note_missed([k for k in away if k not in wait and turns(k)], 2)
            c.executemany("DELETE FROM watch_items WHERE watch_id = ? AND module = ? AND item = ?",
                          [(*key, k) for k in away if not turns(k)])
        write = {k: v for k, v in new.items() if k not in old or old[k] != v or (k in missed and k in shown)}
        c.execute("UPDATE watch_modules SET holes_json = ?, returned = ? WHERE watch_id = ? AND module = ?",
                  (_canon(sorted(holes if WHOLE in lacked else lacked & holes)),
                   0 if sure else returned + (bool(back) or again), *key))
        found += [(module, d) for d in diff]
    c.executemany("INSERT INTO watch_items(watch_id, module, item, attrs_json) VALUES (?,?,?,?)"
                  " ON CONFLICT(watch_id, module, item) DO UPDATE SET attrs_json = excluded.attrs_json,"
                  " missed = 0", [(*key, k, _canon(v)) for k, v in write.items()])
    # these entries only grow
    spare = [k for k in (*sorted(left), *old) if k not in new and (history or part or turns(k))]
    forget = spare[:max(0, len(spare) + len(new) - MAX_ITEMS)]
    c.executemany("DELETE FROM watch_items WHERE watch_id = ? AND module = ? AND item = ?",
                  [(*key, k) for k in forget])
    return state is None, len(forget), pool and bool(wait)


# --------------------------------------------------------------------------- the automatic check (E2)
def due(watch: Mapping[str, Any], now: float) -> bool:
    wait = EVERY[watch["every"]]
    last = watch["last_run"]
    return wait is not None and (last is None or now - last >= wait or last > now)    # clock set back


@contextlib.contextmanager
def only_one(root: Path, name: str = LOCK) -> Iterator[bool]:
    """False when another automatic check is going on. The kernel frees the lock when a process dies."""
    fd = os.open(root / name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
            return
        yield True
    finally:
        os.close(fd)


def case_names(root: Path) -> list[str]:
    from .case import NAME_RE, may_have_db
    return sorted(p.name for p in root.iterdir()
                  if NAME_RE.fullmatch(p.name) and not p.is_symlink() and may_have_db(p))


def auto_counts(root: Path) -> dict[str, int]:
    """How many cases and watches the automatic check looks at. Cases that cannot be read are left out."""
    from .case import Case
    per_case = []
    for name in case_names(root) if root.is_dir() else []:
        with contextlib.suppress(Exception), Case.open(root, name) as case:
            per_case.append(sum(EVERY[w["every"]] is not None for w in watches(case.store)))
    return {"cases": sum(map(bool, per_case)), "watches": sum(per_case)}


async def run_due(root: Path, names: list[str], *, on_event: Callable[[str, RunEvent], None],
                  on_problem: Callable[[str], None]) -> dict[str, int]:
    """Every watch that is due, one after the other. A case that cannot be read or a watch that breaks is
    said and counted; the others still run."""
    from .case import Case
    total = {"checked": 0, "changes": 0, "failed": 0}
    for name in names:
        try:
            with Case.open(root, name) as case:
                for w in watches(case.store):
                    if not due(w, time.time()):
                        continue
                    try:
                        async with contextlib.aclosing(check(case, w["id"], actor="system")) as gen:
                            async for ev in gen:
                                on_event(name, ev)
                                if ev.kind == "finished":
                                    total["checked"] += 1
                                    total["changes"] += ev.data["changes"]
                    except Exception as e:  # noqa: BLE001 - one watch never stops the others
                        total["failed"] += 1
                        on_problem(f"case {name}, watch {w['id']}: {str(e) or type(e).__name__}")
        except CaseNotFound:
            continue                    # deleted since the list was made
        except Exception as e:  # noqa: BLE001 - one damaged case never stops the others
            total["failed"] += 1
            on_problem(f"case {name}: {str(e) or type(e).__name__}")
    return total


def notify(count: int) -> None:
    """The number only: notifications can show on a locked screen."""
    tool = shutil.which("notify-send", path="/usr/bin:/bin")
    if not tool or count < 1:
        return
    text = (f"지켜보는 대상에서 변경 {count}건" if os.environ.get("LANG", "").startswith("ko")
            else f"{count} change{'' if count == 1 else 's'} in what you watch")
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        subprocess.run([tool, "--app-name=OSINT OS", "--", "OSINT OS", text],  # nosec B603 - fixed argv
                       check=False, timeout=10, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)


def _timer(action: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([TIMER, action], check=False, timeout=30,  # nosec B603 - fixed argv, no shell
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace")


def auto_status() -> dict[str, bool]:
    try:
        done = _timer("status")
        state = done.stdout.strip() if done.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        state = ""
    return {"enabled": state == "on", "available": state in ("on", "off")}


def auto_set(enabled: bool) -> None:
    """RuntimeError when it cannot be done."""
    if not auto_status()["available"]:
        raise RuntimeError(f"the automatic check is not available here ({UNIT} cannot be used)")
    try:
        done = _timer("on" if enabled else "off")
    except (OSError, subprocess.SubprocessError) as e:
        raise RuntimeError(f"the timer was not changed: {type(e).__name__}") from e
    if done.returncode:
        raise RuntimeError(f"the timer was not changed: {done.stderr.strip()[:300] or done.returncode}")


def checks(store: Store) -> dict[str, dict[str, int]]:
    """Which runs were checks of a watch, and what they came to (from the audit log)."""
    rows = store._q("SELECT params_json FROM audit WHERE action = 'watch.check' ORDER BY seq DESC LIMIT 1000")

    def number(v: Any) -> int:          # 0.8.0 has taken over imported cases without looking at these
        return len(v) if isinstance(v, list) else v if type(v) is int else 0

    return {str(p.get("run_id")): {"changes": number(p.get("changes")),
                                   "first": number(p.get("baseline")),
                                   "missed": number(p.get("not_checked")),
                                   "waiting": number(p.get("waiting"))}
            for p in (json.loads(r["params_json"]) for r in rows)}
