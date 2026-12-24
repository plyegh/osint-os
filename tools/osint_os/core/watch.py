"""Watches (docs/releases/0.6.0.md, E1 and E2): look again at an entity and say what is different.

A watch keeps, for each of its modules, what the module itself gave the last time (its baseline), not the
merged entity of the case. A baseline is compared with, and replaced by, a complete answer only: after a
module that failed, was skipped or saw only a part, nothing may be called gone. An offline resolver or a
blocked page also looks like an answer with nothing in it: only the second one in a row is believed.
Everything compared here comes from outside and is untrusted: sizes are capped, nothing is interpreted.
"""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess  # nosec B404 - argv lists only
import time
from collections.abc import AsyncIterator, Callable, Iterator, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import audit
from .entities import Entity, Relation
from .module import Module, RunEvent
from .store import Store, merge_attrs

if TYPE_CHECKING:
    from .case import Case

EVERY = {"manual": None, "daily": 20 * 3600.0, "weekly": 6.5 * 86400}     # the timer has a random delay
HUMANS = frozenset({"cli", "gui"})
MAX_WATCHES = 200           # per case
MAX_CHANGES = 2000          # kept per check
MAX_ATTRS = 500             # compared one by one per entity
LEAF, SHOWN, TEXT = 16_000, 1000, 300     # characters: compared value, value in ``changes``, reason
LOCK = ".watch.lock"        # in the folder of the cases; no case can have this name
UNIT = "osint-watch.timer"
TIMER = "/usr/lib/osint-os/watch-timer"     # on|off|status; all that Studio's AppArmor profile allows
AUTO_WARNING = ("Repeated requests tell the sources what is being watched. Only watches with "
                "--every daily or weekly are checked, with the network settings of that moment.")
_NEVER = frozenset({"evidence", "text_evidence"})   # name a file of this one run
# warnings that do not mean that something is missing from the answer
_COMPLETE = frozenset({"list_outdated", "list_unsupported"})
EMPTY = "empty_answer"      # a source that gave something before gives nothing at all, for the first time
_NO_ID = "\t"               # joins the parts of a relation; entity ids never hold a tab


class Given:
    """What each module gave in one run (filled by the runtime)."""

    def __init__(self) -> None:
        self.items: dict[str, dict[str, dict[str, Any]]] = {}
        self.rejected: set[str] = set()     # a finding could not be stored: the answer has a hole

    def entity(self, module: str, entity_id: str, attrs: Mapping[str, Any]) -> None:
        mine = self.items.setdefault(module, {})
        mine[entity_id] = merge_attrs(mine[entity_id], dict(attrs)) if entity_id in mine else dict(attrs)

    def relation(self, module: str, r: Relation) -> None:
        self.items.setdefault(module, {}).setdefault(_NO_ID.join((r.src, r.kind, r.dst)), {})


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
        if start:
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


def _subject(item: str) -> str:
    src, *rest = item.split(_NO_ID)
    return f"{src} -{rest[0]}-> {rest[1]}" if rest else src


# --------------------------------------------------------------------------- the watches of a case
def _row(r: sqlite3.Row) -> dict[str, Any]:
    return {"id": r["id"], "entity_id": r["entity_id"], "modules": json.loads(r["modules_json"]),
            "every": r["every"], "created": r["created"], "last_run": r["last_run"],
            "last_run_id": r["last_run_id"], "unseen": r["unseen"],
            "not_checked": json.loads(r["not_checked_json"])}


def watches(store: Store, watch_id: int | None = None) -> list[dict[str, Any]]:
    rows = store._q("SELECT w.*, (SELECT COUNT(*) FROM changes c WHERE c.watch_id = w.id AND c.id > w.seen)"
                    " AS unseen FROM watches w WHERE ?1 IS NULL OR w.id = ?1 ORDER BY w.id", (watch_id,))
    return [_row(r) for r in rows]


def get(store: Store, watch_id: int) -> dict[str, Any]:
    found = watches(store, watch_id)
    if not found:
        raise LookupError(f"no watch {watch_id} (see `osint watch list`)")
    return found[0]


def default_modules(store: Store, entity: Mapping[str, Any],
                    registry: Mapping[str, type[Module]]) -> list[str]:
    """The passive modules that gave something the last time; without those that only build links."""
    for run in reversed(store.runs()):
        if run["entity_id"] != entity["id"]:
            continue
        gave = [r["module"] for r in run["results"] if r.get("outcome") == "found"]
        names = [m for m in gave if m in registry and registry[m].level == "passive"
                 and entity["type"] in registry[m].input_types and "*" not in registry[m].volatile_attrs]
        if names:
            return names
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
    unknown = [m for m in names if m not in registry]
    if unknown:
        raise LookupError(f"unknown module(s): {', '.join(unknown)}")
    if above := [m for m in names if registry[m].level != "passive"]:
        raise PermissionError(f"a watch is passive; not allowed: {', '.join(above)}")
    if misfits := [m for m in names if ent["type"] not in registry[m].input_types]:
        raise ValueError(f"does not accept input of type {ent['type']}: {', '.join(misfits)}")
    with store.tx() as c:
        have = c.execute("SELECT id FROM watches WHERE entity_id = ? AND modules_json = ?",
                         (entity_id, json.dumps(names))).fetchone()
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


def remove(store: Store, watch_id: int, actor: str) -> bool:
    """Its baseline goes, the changes it found stay: they are part of what the case knows."""
    if actor not in HUMANS:
        raise PermissionError("only the investigator may remove a watch")
    with store.tx() as c:
        if not c.execute("DELETE FROM watches WHERE id = ?", (watch_id,)).rowcount:
            return False
        audit.append(c, actor, "watch.remove", {"watch_id": watch_id})
    return True


def changes(store: Store, since: float = 0.0, watch_id: int | None = None,
            limit: int = 500) -> list[dict[str, Any]]:
    rows = store._q("SELECT * FROM changes WHERE ts > ?1 AND (?2 IS NULL OR watch_id = ?2)"
                    " ORDER BY id DESC LIMIT ?3", (since, watch_id, max(0, min(int(limit), 100_000))))
    return [{"id": r["id"], "watch_id": r["watch_id"], "entity_id": r["entity_id"], "run_id": r["run_id"],
             "ts": r["ts"], "module": r["module"], "kind": r["kind"], "subject": r["subject"],
             "attr": r["attr"], "old": json.loads(r["old_json"]), "new": json.loads(r["new_json"])}
            for r in rows]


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
    for the first time) and ``not_checked``. A run that is stopped leaves the watch as it was."""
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
                result = _keep(store, runtime.registry, watch, checks, given, done, missed, ev.run_id,
                               started, actor)
                if left := result.pop("left_out"):
                    yield RunEvent(kind="log", run_id=ev.run_id, ts=time.time(), data={
                        "level": "warning", "code": "partial",
                        "message": f"{left} more changes are not listed (at most {MAX_CHANGES} per check)"})
                ev.data.update(result)
            yield ev


def _part(data: Mapping[str, Any]) -> dict[str, str] | None:
    """Why the answer is not complete: every warning counts unless it is known to be harmless."""
    for n in data.get("notes") or []:
        if n["code"] == "partial" or (n["level"] != "info" and n["code"] not in _COMPLETE):
            return _reason(n["code"] or "partial", n["message"])
    return None


def _keep(store: Store, registry: Mapping[str, type[Module]], watch: Mapping[str, Any], checks: int,
          given: Given, done: Mapping[str, Mapping[str, Any]], missed: dict[str, dict[str, str]],
          run_id: str, started: float, actor: str) -> dict[str, Any]:
    """Compare and store in one transaction: another check of the same watch sees all of it or nothing."""
    found: list[tuple[str, Change]] = []
    baseline: list[str] = []
    empty_before = {x["module"] for x in watch["not_checked"] if x["code"] == EMPTY}
    answers = {m: {k: flatten(v, registry[m].volatile_attrs) for k, v in given.items.get(m, {}).items()}
               for m in done}
    with store.tx() as c:
        now = c.execute("SELECT checks FROM watches WHERE id = ?", (watch["id"],)).fetchone()
        overtaken = now is None or now[0] != checks
        for m in watch["modules"]:
            if m not in done:
                missed.setdefault(m, _reason("blocked", "above the level of a watch"))
                continue
            if overtaken:       # the baseline is newer than the beginning of this check: which of the two
                                # answers is the older one is not known
                missed[m] = _reason("overtaken", "another check of this watch ended in the meantime")
                continue
            part = _part(done[m])
            if m in given.rejected:
                part = part or _reason("partial", "a part of the answer could not be stored")
            if part:
                missed[m] = part
                if not registry[m].history:
                    continue
            elif m not in empty_before and _nothing(answers[m], watch["entity_id"]) and _gave(c, watch, m):
                missed[m] = _reason(EMPTY, "gave nothing at all this time; it counts as gone if the next "
                                           "answer is empty too")
                continue
            if _update(c, watch, m, answers[m], bool(part), registry[m].history, found):
                baseline.append(m)
        kept = found[:MAX_CHANGES]
        ts = time.time()
        c.executemany(
            "INSERT INTO changes(watch_id, entity_id, run_id, ts, module, kind, subject, attr, old_json,"
            " new_json) VALUES (?,?,?,?,?,?,?,?,?,?)",
            [(watch["id"], watch["entity_id"], run_id, ts, m, kind, _subject(item), attr[:SHOWN],
              _canon(old), _canon(new)) for m, (kind, item, attr, old, new) in kept])
        not_checked = [{"module": m, **missed[m]} for m in watch["modules"] if m in missed]
        if now is not None and not overtaken:
            c.execute("UPDATE watches SET checks = checks + 1, last_run = ?, last_run_id = ?,"
                      " not_checked_json = ? WHERE id = ?",
                      (started, run_id, _canon(not_checked), watch["id"]))
        audit.append(c, actor, "watch.check", {
            "watch_id": watch["id"], "run_id": run_id, "changes": len(kept), "baseline": baseline,
            "not_checked": [x["module"] for x in not_checked]})
    return {"changes": len(kept), "baseline": baseline, "not_checked": not_checked,
            "left_out": len(found) - len(kept)}


def _nothing(items: Items, input_id: str) -> bool:
    return not any(attrs or item != input_id for item, attrs in items.items())


def _gave(c: sqlite3.Connection, watch: Mapping[str, Any], module: str) -> bool:
    row = c.execute("SELECT 1 FROM watch_items WHERE watch_id = ? AND module = ? AND (item != ? OR"
                    " attrs_json != '{}') LIMIT 1", (watch["id"], module, watch["entity_id"])).fetchone()
    return row is not None


def _update(c: sqlite3.Connection, watch: Mapping[str, Any], module: str, new: Items, part: bool,
            history: bool, found: list[tuple[str, Change]]) -> bool:
    """Compare with the baseline and bring it up to date; True when this is the first one."""
    key = (watch["id"], module)
    state = c.execute("SELECT partial FROM watch_modules WHERE watch_id = ? AND module = ?", key).fetchone()
    old: Items = {r[0]: json.loads(r[1]) for r in c.execute(
        "SELECT item, attrs_json FROM watch_items WHERE watch_id = ? AND module = ?", key)}
    if state is None:
        c.execute("INSERT INTO watch_modules(watch_id, module, partial) VALUES (?,?,?)", (*key, int(part)))
        write = new
    else:
        diff = compare(old, new, watch["entity_id"], history=history)
        if part:                    # new things only; what is known already stays as it is
            diff = [d for d in diff if d[0] == "added"]
            write = {k: v for k, v in new.items() if k not in old}
        else:
            if state[0]:            # the first look was incomplete: what it lacked is not new
                diff = [d for d in diff if d[0] != "added"]
                c.execute("UPDATE watch_modules SET partial = 0 WHERE watch_id = ? AND module = ?", key)
            if history:
                new = {k: {**old.get(k, {}), **v} for k, v in new.items()}
            else:
                c.executemany("DELETE FROM watch_items WHERE watch_id = ? AND module = ? AND item = ?",
                              [(*key, k) for k in old if k not in new])
            write = {k: v for k, v in new.items() if k not in old or old[k] != v}
        found += [(module, d) for d in diff]
    c.executemany("INSERT INTO watch_items(watch_id, module, item, attrs_json) VALUES (?,?,?,?)"
                  " ON CONFLICT(watch_id, module, item) DO UPDATE SET attrs_json = excluded.attrs_json",
                  [(*key, k, _canon(v)) for k, v in write.items()])
    return state is None


# --------------------------------------------------------------------------- the automatic check (E2)
def due(watch: Mapping[str, Any], now: float) -> bool:
    wait = EVERY[watch["every"]]
    last = watch["last_run"]
    return wait is not None and (last is None or now - last >= wait or last > now)    # clock set back


@contextlib.contextmanager
def only_one(root: Path) -> Iterator[bool]:
    """False when another automatic check is going on. The kernel frees the lock when a process dies."""
    fd = os.open(root / LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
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
    from .case import NAME_RE
    return sorted(p.name for p in root.iterdir()
                  if NAME_RE.fullmatch(p.name) and not p.is_symlink() and (p / "case.db").is_file())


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
