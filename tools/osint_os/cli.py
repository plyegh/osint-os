"""``osint`` command line (docs/contracts/cli.md). argparse only, no extra dependencies.

Exit codes: 0 ok, 1 usage, 2 not found, 3 policy denied, 4 partial failure; 128 + signal when
stopped by Ctrl-C, SIGTERM or a closed terminal.
Collected data is untrusted: human output is stripped of control characters (no terminal
escape injection) and ``--json`` output is ASCII-escaped JSON, one object per line.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import signal
import sqlite3
import sys
from collections.abc import AsyncGenerator, Callable, Coroutine
from pathlib import Path
from types import ModuleType
from typing import Any, NoReturn

from . import __version__
from .config import user_config_dir
from .core import system_cmds as sysc
from .core.case import Case, validate_name
from .core.confirm import human_confirm, sanitize
from .core.errors import CaseNotFound, InvalidCaseName
from .core.fsutil import ensure_private_dir, write_private
from .core.module import RunEvent

EXIT_OK, EXIT_USAGE, EXIT_NOT_FOUND, EXIT_DENIED, EXIT_PARTIAL = 0, 1, 2, 3, 4


def _api() -> ModuleType:
    """``osint_os.api`` pulls in the runtime (httpx, dnspython, all modules): import it only in
    the commands that need it, so ``--version``, ``security``, ``net``, ``doctor`` stay fast."""
    from . import api
    return api


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"{self.prog}: error: {message}\n")


def out(text: str) -> None:
    print(sanitize(text, limit=100_000), flush=True)      # progress must show in a pipe too


def out_json(obj: Any) -> None:
    print(json.dumps(obj, ensure_ascii=True, sort_keys=True, default=str), flush=True)


def err(text: str) -> None:
    print(f"osint: {sanitize(text)}", file=sys.stderr)


# --------------------------------------------------------------------------- current case
def _current_file() -> Path:
    return user_config_dir() / "current-case"


def current_case_name(explicit: str | None) -> str:
    if explicit:
        return validate_name(explicit)
    f = _current_file()
    if f.is_file():
        name = f.read_text(encoding="utf-8", errors="replace").strip()
        if name:
            return validate_name(name)
    raise CaseNotFound("no case selected: use `osint case use <name>` or --case NAME")


def _open(explicit: str | None) -> Case:
    return _api().open_case(current_case_name(explicit))


# --------------------------------------------------------------------------- simple commands
def cmd_detect(a: argparse.Namespace) -> int:
    cands = _api().detect(a.input)
    if not cands:
        err("nothing detected")
        return EXIT_NOT_FOUND
    for c in cands:
        out_json(c) if a.json else out(f"{c['type']:15} {c['value']}")
        if c.get("sensitive"):
            err(f"looks like an identity or payment number ({c['sensitive']}); `osint run` will not use it "
                "unless you choose a type")
    return EXIT_OK


def cmd_suggest(a: argparse.Namespace) -> int:
    items = _api().suggest(a.input, limit=a.limit, category=a.category)
    if not items:
        err("no suggestions (catalog missing or nothing matches)")
        return EXIT_NOT_FOUND
    for it in items:
        if a.json:
            out_json(it)
        else:
            flags = ",".join(it.get("flags") or [])
            out(f"{it.get('name', '?')} — {it.get('url', '')}" + (f" [{flags}]" if flags else ""))
    return EXIT_OK


def cmd_catalog(a: argparse.Namespace) -> int:
    try:
        from . import catalog
        load, search, stats = catalog.load, catalog.search, catalog.stats  # type: ignore[attr-defined]
    except (ImportError, AttributeError):
        err("catalog is not available (osint_os.catalog not installed)")
        return EXIT_NOT_FOUND
    if a.action == "stats":
        out_json(stats()) if a.json else out(json.dumps(stats(), indent=2, ensure_ascii=False))
        return EXIT_OK
    if a.action == "search":
        for it in search(a.arg or "", limit=a.limit):
            out_json(it) if a.json else out(f"{it.get('id')}: {it.get('name')} — {it.get('url')}")
        return EXIT_OK
    for it in load().get("items", []):
        if it.get("id") == a.arg:
            out_json(it) if a.json else out(json.dumps(it, indent=2, ensure_ascii=False))
            return EXIT_OK
    err(f"no catalog item {a.arg!r}")
    return EXIT_NOT_FOUND


def cmd_modules(a: argparse.Namespace) -> int:
    for m in _api().list_modules():
        if a.json:
            out_json(m)
        else:
            reason = m.get("reason") or "missing " + ",".join(m["missing"])
            avail = "ok" if m["available"] else f"unavailable ({reason})"
            out(f"{m['name']:28} {m['level']:8} {','.join(m['input_types']):30} {avail}")
    return EXIT_OK


# --------------------------------------------------------------------------- case commands
def cmd_case(a: argparse.Namespace) -> int:
    if a.action == "new":
        scope = [s for s in (a.scope or "").split(",") if s.strip()]
        with _api().create_case(a.name, title=a.title or "", description=a.desc or "", scope=scope) as c:
            c.audit_event("cli", "case.select", {"name": c.name})
            name = c.name
        ensure_private_dir(user_config_dir())
        write_private(_current_file(), (name + "\n").encode())
        out(f"created case {name} ({_api().cases_root() / name}) and selected it")
        return EXIT_OK
    if a.action == "list":
        cur = _current_file().read_text().strip() if _current_file().is_file() else ""
        damaged = False
        for c in _api().list_cases(include_damaged=True):
            damaged = damaged or bool(c.get("damaged"))
            if a.json:
                out_json(c)
            else:
                mark = "*" if c["name"] == cur else " "
                about = "  ".join(x for x in (c["title"], c["description"]) if x)
                what = f"{c['entities']:6} entities  {about}"
                if c.get("damaged"):
                    what = f"DAMAGED: {c['error']}"
                out(f"{mark} {c['name']:24} {what}")
        return EXIT_PARTIAL if damaged else EXIT_OK
    if a.action == "use":
        _api().open_case(validate_name(a.name)).close()
        ensure_private_dir(user_config_dir())
        write_private(_current_file(), (a.name + "\n").encode())
        out(f"current case: {a.name}")
        return EXIT_OK
    if a.action == "import":
        with _api().import_case(Path(a.name), name=a.as_name, actor="cli") as c:
            if a.json:
                out_json({"name": c.name, "path": str(c.path)})
                return EXIT_OK
            out(f"imported as case {c.name} ({c.path}); select it with: osint case use {c.name}")
            out("not taken over: permission for outside AI services, approvals, scope, reports, schedule of "
                "watches; local paths")
        return EXIT_OK
    with _open(a.name) as c:
        if a.action == "show":
            info = {"name": c.name, "path": str(c.path), **c.settings,
                    "counts": {t: c.store.count(t) for t in ("entities", "relations", "evidence", "runs")}}
            out_json(info) if a.json else out(json.dumps(info, indent=2, ensure_ascii=False))
            return EXIT_OK
        if a.action == "verify":
            ok, msg = c.verify_audit()
            bad = c.verify_evidence()
            out(f"audit: {'OK' if ok else 'BROKEN'} — {msg}")
            out(f"evidence: {'OK' if not bad else f'{len(bad)} problem(s)'}")
            for sha, problem in bad:
                out(f"  bad evidence {sha}: {problem}")
            return EXIT_OK if ok and not bad else EXIT_PARTIAL
        dest = Path(a.output) if a.output else c.path / "exports"
        if a.format != "archive":
            out(str(c.export_data(a.format, dest)))
            return EXIT_OK
        path = c.export(dest)
        out(str(path))
        from .core.importer import problem
        if (bad := problem(path)) is None:
            return EXIT_OK
        err("WARNING: it could not be checked whether this archive can be imported again: " + bad["message"]
            if bad["code"] == "unchecked" else
            f"WARNING: this archive CANNOT be imported again, do not use it as a backup: {bad['message']} "
            f"[{bad['code']}]. Look for damage with: osint case verify {c.name}")
        return EXIT_PARTIAL


# --------------------------------------------------------------------------- runs
def _level(a: argparse.Namespace) -> str:
    return "active" if a.active else "direct" if a.direct else "passive"


def _confirm_active(case: Case, target: str) -> bool:
    if not case.settings["scope"]:
        raise PermissionError("--active needs a case scope (osint case new NAME --scope ...)")
    from .core.confirm import confirm_typed, has_tty
    if not has_tty():
        err("--active requires an interactive terminal confirmation")
        return False
    return confirm_typed(f"ACTIVE collection (scanning) against {target} in case {case.name}.\n"
                         "Only proceed if you are authorised to test this target.", case.name)


_LONG_ATTRS = frozenset({"evidence", "text_evidence", "path", "catalog_tools", "text", "sources"})


def brief_attrs(attrs: dict[str, Any], limit: int = 8) -> str:
    """The key attributes of an entity on one line: ``exif.Model=Pixel 8 | has_gps=True | links: 12``."""
    parts: list[str] = []
    links = 0
    for k, v in attrs.items():
        if k in _LONG_ATTRS or v is None or v == "" or v == [] or v == {}:
            continue
        if isinstance(v, dict) and ("links" in k or all(str(x).startswith("http") for x in v.values())):
            links += sum(str(x).startswith("http") for x in v.values())
            continue
        items = [(f"{k}.{k2}", v2) for k2, v2 in v.items()] if isinstance(v, dict) else [(k, v)]
        for name, val in items:
            if val is None or val == "" or val == [] or val == {} or isinstance(val, dict):
                continue
            s = ", ".join(str(x) for x in val[:5]) if isinstance(val, list) else str(val)
            s = " ".join(s[:400].split())           # one line, whatever the material contains
            parts.append(f"{name}={s if len(s) <= 80 else s[:80] + '…'}")
    more = [f"links: {links} (osint show ID)"] if links else []
    if len(parts) > limit:
        more.append(f"+{len(parts) - limit} more")
    return " | ".join(parts[:limit] + more)


def _print_event(ev: RunEvent) -> None:
    d, m = ev.data, ev.module
    match ev.kind:
        case "started":
            out(f"run {ev.run_id[:8]} on {d['entity']['id']} (level {d['level_max']}, "
                f"{len(d['modules'])} module(s))")
        case "module_started":
            out(f"  > {m}")
        case "entity":
            brief = brief_attrs(d["attrs"])
            out(f"  + {d['id']}  [{m}]" + (f"\n      {brief}" if brief else ""))
        case "relation":
            out(f"  ~ {d['src']} -{d['kind']}-> {d['dst']}")
        case "evidence":
            out(f"  # evidence {d['sha256'][:16]} {d.get('url', '')}")
        case "log":
            out(f"  . {d.get('level', 'info')} {m}: {d.get('message', '')}")
        case "module_finished":
            word = {"nothing": "nothing found", "not_checked": "NOT CHECKED"}.get(d.get("outcome", ""), "ok")
            out(f"  = {m} {word} ({d.get('findings', 0)} findings, {d.get('seconds', 0)}s)")
        case "module_error":
            out(f"  ! {m} [{d.get('code', 'error')}]: {d.get('message', '')}")
        case "finished" if d["status"] == "nothing_to_run":
            out("nothing to run: no module that can run here accepts this input (see `osint modules`, or "
                "choose another type with --type)")
        case "finished":
            out(f"done: {d['status']} — {d['entities']} entities, {d['relations']} relations, "
                f"{d['evidence']} evidence, {d['errors']} error(s)")
    if ev.kind == "finished" and "changes" in d:
        _print_check(d)


async def _consume(gen: AsyncGenerator[RunEvent, None], as_json: bool, asked: bool = False) -> int:
    status, selected = "ok", 0
    async with contextlib.aclosing(gen):
        async for ev in gen:
            out_json(ev.to_dict()) if as_json else _print_event(ev)
            if ev.kind == "started":
                selected = len(ev.data["modules"])
            if ev.kind == "finished":
                status = ev.data.get("status", "ok")
    if status == "nothing_to_run" and asked and not selected:
        return EXIT_USAGE           # -m named modules, and none of them accepts this type
    return EXIT_OK if status == "ok" else EXIT_PARTIAL


def _run_async(coro: Coroutine[Any, Any, int]) -> int:
    """asyncio.run with SIGTERM and SIGHUP (closed terminal) stopping the run like Ctrl-C: tools are
    killed, work directories removed and the run recorded as cancelled."""
    import asyncio
    got: list[int] = []

    async def main() -> int:
        task = asyncio.current_task()
        assert task is not None  # nosec B101 - inside asyncio.run

        def stop(sig: int) -> None:
            got.append(sig)
            task.cancel()

        for sig in (signal.SIGTERM, signal.SIGHUP):
            if signal.getsignal(sig) != signal.SIG_IGN:         # nohup
                asyncio.get_running_loop().add_signal_handler(sig, stop, sig)
        return await coro

    try:
        return asyncio.run(main())
    except asyncio.CancelledError:
        return 128 + (got[0] if got else signal.SIGINT)


def _modules(a: argparse.Namespace) -> list[str] | None:
    return [m.strip() for m in a.modules.split(",") if m.strip()] if a.modules else None


def _options(a: argparse.Namespace) -> dict[str, str] | None:
    return {"phone_country": a.country} if a.country else None


def cmd_run(a: argparse.Namespace) -> int:
    with _open(a.case) as c:
        if a.active and not _confirm_active(c, a.input):
            return EXIT_DENIED
        return _run_async(_consume(c.run(a.input, modules=_modules(a), level_max=_level(a), actor="cli",
                                         allow_local_files=True, type=a.type, options=_options(a)),
                                   a.json, bool(a.modules)))


def cmd_pivot(a: argparse.Namespace) -> int:
    with _open(a.case) as c:
        if c.store.get_entity(a.entity_id) is None:
            raise LookupError(f"no entity {a.entity_id!r} in case {c.name}")
        if a.active and not _confirm_active(c, a.entity_id):
            return EXIT_DENIED
        return _run_async(_consume(c.pivot(a.entity_id, modules=_modules(a), level_max=_level(a),
                                           actor="cli", allow_local_files=True, options=_options(a)),
                                   a.json, bool(a.modules)))


# --------------------------------------------------------------------------- watches
def _print_check(d: dict[str, Any]) -> None:
    for x in d["not_checked"]:
        out(f"NOT CHECKED: {x['module']}: {x['message'] or x['code']}")
    if d["baseline"]:
        out(f"first look, compared from the next check on: {', '.join(d['baseline'])}")
    compared = d["modules"] > len({x["module"] for x in d["not_checked"]} | set(d["baseline"]))
    if d["changes"] or compared:
        out(f"changes: {d['changes'] or 'none'}" + (" (see `osint watch changes`)" if d["changes"] else ""))


def _print_change(c: dict[str, Any]) -> None:
    import time

    def text(v: Any) -> str:
        s = "nothing" if v is None else v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
        s = " ".join(s.split())             # one line, whatever the source sent
        return s if len(s) <= 200 else s[:200] + "…"
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(c["ts"]))
    what = f"  {c['attr']}: {text(c['old'])} => {text(c['new'])}" if c["kind"] == "changed" else ""
    out(f"{when}  {c['kind']:7}  {' '.join(c['subject'].split())}{what}"
        f"  [{c['module']}, watch {c['watch_id']}]")


def _since(text: str | None) -> float:
    """``7d``, ``12h`` or ``2026-12-24`` (local time)."""
    import re
    import time
    if not text:
        return 0.0
    if m := re.fullmatch(r"([0-9]{1,5})([dh])", text):
        return time.time() - int(m[1]) * (86400 if m[2] == "d" else 3600)
    try:
        return time.mktime(time.strptime(text, "%Y-%m-%d"))
    except (ValueError, OverflowError):
        raise ValueError(f"--since {text[:40]!r}: use 7d, 12h or a date like 2026-12-24") from None


def _watch_auto(a: argparse.Namespace) -> int:
    from .core import watch
    if a.arg not in ("on", "off", "status"):
        err("usage: osint watch auto on|off|status")
        return EXIT_USAGE
    state = watch.auto_status()
    if a.arg != "status":
        if not state["available"]:
            err(f"the automatic check is not available here ({watch.UNIT} cannot be used)")
            return EXIT_NOT_FOUND
        watch.auto_set(a.arg == "on")
        state = watch.auto_status()
    if a.json:
        out_json(state)
    else:
        out("automatic check: " + ("on, once a day" if state["enabled"] else "off" if state["available"]
                                   else "not available here"))
    if a.arg == "on":
        err(watch.AUTO_WARNING)
    return EXIT_OK


def _watch_due(a: argparse.Namespace) -> int:
    """What the timer runs."""
    from .core import watch
    root = _api().cases_root()
    if a.all_cases and not root.is_dir():
        return EXIT_OK
    names = watch.case_names(root) if a.all_cases else [current_case_name(a.case)]
    total: dict[str, int] = {}

    def show(case: str, ev: RunEvent) -> None:
        if a.json:
            out_json({"case": case, **ev.to_dict()})
        elif ev.kind == "finished":         # into the journal: how many, never what or whom
            out(f"checked: {ev.data['changes']} change(s), "
                f"{len(ev.data['not_checked'])} source(s) not checked")

    async def work() -> int:
        total.update(await watch.run_due(root, names, on_event=show, on_problem=err))
        return EXIT_OK

    with watch.only_one(root) as free:
        if not free:
            err("another automatic check is going on; nothing done")
            return EXIT_OK
        code = _run_async(work())
    if code:
        return code
    watch.notify(total["changes"])
    return EXIT_PARTIAL if total["failed"] else EXIT_OK


def _watch_id(a: argparse.Namespace) -> int:
    if not (a.arg or "").isdecimal() or len(a.arg) > 15:
        raise ValueError(f"osint watch {a.action}: the number of a watch is needed (see `osint watch list`)")
    return int(a.arg)


def cmd_watch(a: argparse.Namespace) -> int:
    if a.action == "auto":
        return _watch_auto(a)
    if a.due or a.all_cases:
        if a.action != "run" or a.arg or not a.due or (a.all_cases and a.case):
            err("usage: osint watch run --due [--all-cases | --case NAME]")
            return EXIT_USAGE
        return _watch_due(a)
    with _open(a.case) as c:
        if a.action == "add":
            if not a.arg:
                raise ValueError("osint watch add: an entity id is needed (see `osint entities`)")
            w = c.add_watch(a.arg, modules=_modules(a), every=a.every, actor="cli")
            out_json(w) if a.json else out(
                f"watch {w['id']}: {w['entity_id']} ({w['every']}) with {', '.join(w['modules'])}\n"
                f"take the first look now: osint watch run {w['id']}")
            return EXIT_OK
        if a.action == "list":
            for w in c.watches():
                last = "never checked" if w["last_run"] is None else f"{w['unseen']} new change(s)"
                missed = f", {len(w['not_checked'])} source(s) not checked" if w["not_checked"] else ""
                out_json(w) if a.json else out(f"{w['id']:4}  {w['every']:7} {w['entity_id']}  {last}{missed}"
                                               f"\n      {', '.join(w['modules'])}")
            return EXIT_OK
        if a.action == "rm":
            watch_id = _watch_id(a)
            if not c.remove_watch(watch_id, actor="cli"):
                raise LookupError(f"no watch {watch_id} (see `osint watch list`)")
            out(f"watch {watch_id} removed; the changes it found stay in the case")
            return EXIT_OK
        if a.action == "changes":
            only = _watch_id(a) if a.arg else None
            rows = c.changes(since=_since(a.since), watch_id=only, limit=a.limit)
            for row in rows:
                out_json(row) if a.json else _print_change(row)
            if rows and not a.json:
                c.mark_changes_seen(rows[0]["id"], watch_id=only)
            elif not rows:
                err("no changes")
            return EXIT_OK
        ids = [_watch_id(a)] if a.arg else [w["id"] for w in c.watches()]
        if not ids:
            raise LookupError("this case has no watch (see `osint watch add`)")
        codes = []
        for watch_id in ids:
            codes.append(_run_async(_consume(c.run_watch(watch_id, actor="cli"), a.json)))
            if codes[-1] > 128:
                break                       # stopped by the user
        return max(codes)


# --------------------------------------------------------------------------- looking at a case
def cmd_entities(a: argparse.Namespace) -> int:
    with _open(a.case) as c:
        for e in c.entities(type=a.type, q=a.q, limit=a.limit):
            brief = brief_attrs(e["attrs"], 4)
            out_json(e) if a.json else out(e["id"] + (f"\n      {brief}" if brief else ""))
    return EXIT_OK


def cmd_show(a: argparse.Namespace) -> int:
    with _open(a.case) as c:
        e = c.entity(a.entity_id)
    if e is None:
        raise LookupError(f"no entity {a.entity_id!r} in this case (see `osint entities`)")
    if a.json:
        out_json(e)
        return EXIT_OK
    out(f"{e['type']}: {e['value']}")
    out(f"sources: {', '.join(e['sources'])}  trust: {e['trust']}")
    out(json.dumps(e["attrs"], indent=2, ensure_ascii=False, sort_keys=True, default=str))
    for r in e["relations"]:
        out(f"  ~ {r['src']} -{r['kind']}-> {r['dst']}")
    for ev in e["evidence"]:
        out(f"  # evidence {ev['sha256']} {ev['module']} {ev['url']}")
    for n in e["notes"]:
        out(f"  note ({n['actor']}): {n['text']}")
    return EXIT_OK


def cmd_note(a: argparse.Namespace) -> int:
    if not a.text.strip():
        raise ValueError("the note is empty")
    with _open(a.case) as c:
        c.add_note(a.entity_id, a.text, "cli")
    out(f"note added to {a.entity_id}")
    return EXIT_OK


def cmd_findings(a: argparse.Namespace) -> int:
    from .core.findings import describe
    if (a.action == "list") != (a.id is None):
        err("usage: osint findings [list] | confirm ID | reject ID | reopen ID")
        return EXIT_USAGE
    with _open(a.case) as c:
        if a.action != "list":
            rows = [c.set_finding_status(a.id, {"confirm": "confirmed", "reject": "rejected",
                                                "reopen": "open"}[a.action], "cli")]
        else:
            rows = c.findings()
    for f in rows:
        mark = "!" if f["severity"] == "check" else " "
        if a.json:
            out_json(f)
            continue
        verdict = {"confirmed": "same subject", "rejected": "different subject"}.get(
            f["status"], f["status"]) if f["kind"] == "sanctions_candidate" else f["status"]
        out(f"{mark} {f['id']}  {verdict:9}  {describe(f)}")
    if a.action == "list" and not a.json:
        out("Taken from the material automatically, not verified as fact." if rows else "no findings yet")
    return EXIT_OK


def _dot_str(s: str) -> str:
    return '"' + sanitize(s, 1000).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ") + '"'


def cmd_graph(a: argparse.Namespace) -> int:
    with _open(a.case) as c:
        g = c.graph()
    if a.format == "json":
        print(json.dumps(g, ensure_ascii=True, sort_keys=True))
        return EXIT_OK
    lines = ["digraph osint {", "  node [shape=box];"]
    for n in g["nodes"]:
        lines.append(f"  {_dot_str(n['data']['id'])} [label={_dot_str(n['data']['label'])}];")
    for e in g["edges"]:
        d = e["data"]
        lines.append(f"  {_dot_str(d['source'])} -> {_dot_str(d['target'])} [label={_dot_str(d['kind'])}];")
    lines.append("}")
    print("\n".join(lines))
    return EXIT_OK


def cmd_report(a: argparse.Namespace) -> int:
    with _open(a.case) as c:
        out(str(c.report(a.format, out=Path(a.output) if a.output else None, lang=a.lang)))
    return EXIT_OK


# --------------------------------------------------------------------------- approvals
def _find_approval(approval_id: str, explicit: str | None) -> tuple[Case, dict[str, Any]]:
    names: list[str] = []
    try:
        names.append(current_case_name(explicit))
    except (CaseNotFound, InvalidCaseName):
        pass
    names += [c["name"] for c in _api().list_cases() if c["name"] not in names]
    for n in names:
        c = _api().open_case(n)
        ap = c.get_approval(approval_id)
        if ap is not None:
            return c, ap
        c.close()
    raise LookupError(f"no approval {approval_id!r}")


def cmd_approvals(a: argparse.Namespace) -> int:
    if a.action == "list":
        with _open(a.case) as c:
            for ap in c.approvals(a.status):
                out_json(ap) if a.json else out(
                    f"{ap['id']}  {ap['status']:8} {ap['actor']:16} {ap['tool']} "
                    f"{json.dumps(ap['args'], ensure_ascii=False)[:200]}  {ap['reason'][:120]}")
        return EXIT_OK
    if not a.id:
        err("approval id required")
        return EXIT_USAGE
    case, ap = _find_approval(a.id, a.case)
    with case:
        if ap["status"] != "pending":
            err(f"approval {ap['id']} is already {ap['status']}")
            return EXIT_DENIED
        approve = a.action == "approve"
        verb = "APPROVE" if approve else "DENY"
        summary = (f"{verb} request {ap['id']} in case {case.name}\n"
                   f"requested by: {ap['actor']}\ntool: {ap['tool']}\n"
                   f"args: {json.dumps(ap['args'], ensure_ascii=False, sort_keys=True)[:1200]}\n"
                   f"reason: {ap['reason'][:400]}")
        answer = human_confirm(f"OSINT OS — {verb.lower()} request", summary, ap["id"][-6:],
                               ok_label="Approve" if approve else "Deny")
        if answer is None:
            case.audit_event("cli", "approval.resolve", {"id": ap["id"]}, "denied: no human confirmation")
            err("approvals need a human: run this in a desktop session (dialog) or an interactive terminal")
            return EXIT_DENIED
        if not answer:
            case.audit_event("cli", "approval.resolve", {"id": ap["id"], "action": a.action},
                             "cancelled by user")
            err("cancelled")
            return EXIT_DENIED
        res = case.resolve_approval(ap["id"], approve, "cli")
        out(f"{res['id']}: {res['status']}")
    return EXIT_OK


# --------------------------------------------------------------------------- delegations
def cmd_tools(a: argparse.Namespace) -> int:
    return sysc.cmd_tools(a.action, a.name, a.json)


def cmd_net(a: argparse.Namespace) -> int:
    args = [a.action] + ([a.value] if a.value else [])
    if a.action in ("tor", "lan") and not a.value:
        err(f"usage: osint net {a.action} " + ("on|off" if a.action == "tor" else "allow|deny"))
        return EXIT_USAGE
    allowed = {"status": {None}, "tor": {"on", "off"}, "lan": {"allow", "deny"}}
    if a.value not in allowed[a.action]:
        err(f"invalid value {a.value!r} for `net {a.action}`")
        return EXIT_USAGE
    return sysc.cmd_net(args)


def cmd_doctor(a: argparse.Namespace) -> int:
    return sysc.cmd_doctor(a.json)


def cmd_update(a: argparse.Namespace) -> int:
    return sysc.cmd_update(a.check, getattr(a, "data", False))


def cmd_data(a: argparse.Namespace) -> int:
    """Local data lists. The only place that downloads them: a person asks for it here."""
    from .core import datalists
    if (a.action == "update") != (a.what is not None):
        err("usage: osint data status | update sanctions")
        return EXIT_USAGE
    if a.action == "status":
        rows = datalists.status()
    else:
        from .config import load_config

        async def update() -> int:
            rows.extend(await datalists.update_sanctions(
                load_config(), say=lambda label: None if a.json else out(f"downloading: {label}")))
            return EXIT_OK
        rows = []
        if code := _run_async(update()):
            return code
    for r in rows:
        if a.json:
            out_json(r)
            continue
        have = r["state"] in ("ok", "outdated")
        about = (f"{datalists.as_of(r)}  {r['entries']} entries, {datalists.age_text(r)}" if have
                 else "not on this computer" if r["state"] == "missing" else r.get("error", ""))
        out(f"{r['list']:10} {r['state']:9} {about}")
        if r.get("updated") is False:
            err(f"{r['list']}: not updated: {r['error']}" + ("; the older copy is kept" if have else ""))
    if a.action == "status" and any(r["state"] != "ok" for r in rows):
        err(f"get the newest lists with: {datalists.UPDATE_COMMAND}")
    return EXIT_PARTIAL if any(r.get("updated") is False for r in rows) else EXIT_OK


def cmd_security(a: argparse.Namespace) -> int:
    """Show the weekly security-watch report (osint-secwatch.timer)."""
    from . import secwatch
    try:
        rep = secwatch.load_report()
    except (OSError, ValueError) as e:
        err(f"cannot read the security report: {type(e).__name__}")
        return 1
    if a.brief:
        msg = secwatch.brief(rep) if rep else ""
        if msg:
            print(msg)
        return 0
    st = secwatch.load_status()
    failed = ""
    if st.get("error"):
        failed = (f"The last security check ({st['time']}) failed: {sanitize(st['error'], 200)}\n"
                  "Check the network mode (osint net status); in Tor-strict mode the feeds may be "
                  "unreachable.\n")
    elif st.get("note"):
        failed = f"The last security check ({st['time']}) was {sanitize(st['note'], 200)}.\n"
    if rep is None:
        print(failed + "No security report yet. It is produced weekly by osint-secwatch.timer;\n"
              "run it now with: sudo systemctl start osint-secwatch.service")
        return 1
    if failed and not a.json:
        print(failed + "Showing the previous report.\n")
    if a.json:
        print(json.dumps(rep, ensure_ascii=True))
        return 0
    sys.stdout.write(secwatch.render_text(rep, show_all=a.all))
    print("Refresh: sudo systemctl start osint-secwatch.service | apply fixes: osint update")
    return 0


def cmd_ai(a: argparse.Namespace) -> int:
    if a.action == "setup":
        if not a.provider:
            print("usage: osint ai setup claude|codex|grok|ollama", file=sys.stderr)
            return 1
        return sysc.cmd_ai_setup(a.provider)
    # `osint ai claude|codex`: start the pinned CLI as the unprivileged osint-ai user
    from .ai import launch
    return launch.main([a.action])


def _read_key_value(name: str) -> str:
    """The key value from a hidden prompt (TTY) or stdin (pipe). Never from argv."""
    from .core.secrets_store import MAX_SECRET_BYTES
    if sys.stdin is not None and sys.stdin.isatty():
        import getpass
        return getpass.getpass(f"value for {name} (input hidden): ")
    raw = sys.stdin.buffer.read(MAX_SECRET_BYTES + 2) if sys.stdin is not None else b""
    if len(raw) > MAX_SECRET_BYTES + 1:      # allow one trailing newline
        raise ValueError(f"secret value is longer than {MAX_SECRET_BYTES} bytes")
    try:
        return raw.decode("utf-8").rstrip("\r\n")
    except UnicodeDecodeError:
        raise ValueError("secret value is not valid UTF-8") from None


def cmd_keys(a: argparse.Namespace) -> int:
    """Data-source API keys in the OS keyring. Values are never printed, logged or taken from argv."""
    from .core import secrets_store as ss
    if a.action == "list":
        have_tool = ss.keyring_available()
        for name in sorted(ss.SOURCE_KEYS):
            state = ("set" if ss.has_secret(name) else "unset") if have_tool else "unknown"
            if a.json:
                out_json({"name": name, "description": ss.SOURCE_KEYS[name], "state": state})
            else:
                out(f"{name:24} {state:8} {ss.SOURCE_KEYS[name]}")
        if not have_tool:
            err("secret-tool (libsecret-tools) is not installed; keys cannot be read or stored")
        return EXIT_OK
    if not a.name:
        err(f"keys {a.action}: missing key name (see `osint keys list`)")
        return EXIT_USAGE
    if a.name not in ss.SOURCE_KEYS:
        err(f"unknown key {a.name!r}; known: {', '.join(sorted(ss.SOURCE_KEYS))}")
        return EXIT_NOT_FOUND
    try:
        if a.action == "set":
            ss.store_secret(a.name, _read_key_value(a.name))
            out(f"stored {a.name} in the keyring")
            return EXIT_OK
        if ss.delete_secret(a.name):
            out(f"removed {a.name} from the keyring")
            return EXIT_OK
        out(f"{a.name} was not set")
        return EXIT_NOT_FOUND
    except RuntimeError as e:
        err(str(e))
        return EXIT_USAGE
    except EOFError:
        err("no value given")
        return EXIT_USAGE


def cmd_studio(a: argparse.Namespace) -> int:
    return sysc.cmd_studio()


# --------------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = _Parser(prog="osint", description="OSINT OS engine CLI")
    p.add_argument("--version", action="version", version=f"osint-os {__version__}")
    sub = p.add_subparsers(dest="command", required=True, parser_class=_Parser)

    def cmd(name: str, fn: Callable[[argparse.Namespace], int], help_: str, *, js: bool = False,
            case: bool = False) -> argparse.ArgumentParser:
        sp = sub.add_parser(name, help=help_)
        sp.set_defaults(func=fn)
        if js:
            sp.add_argument("--json", action="store_true", help="one JSON object per line")
        if case:
            sp.add_argument("--case", metavar="NAME", help="case (default: current case)")
        return sp

    cmd("detect", cmd_detect, "show detected entity types", js=True).add_argument("input")
    sp = cmd("suggest", cmd_suggest, "suggest catalog tools for an input", js=True)
    sp.add_argument("input")
    sp.add_argument("--category")
    sp.add_argument("--limit", type=int, default=15)
    sp = cmd("catalog", cmd_catalog, "browse the tool catalog", js=True)
    sp.add_argument("action", choices=["stats", "search", "show"])
    sp.add_argument("arg", nargs="?")
    sp.add_argument("--limit", type=int, default=20)
    cmd("modules", cmd_modules, "list engine modules", js=True)

    sp = cmd("case", cmd_case, "manage cases", js=True)
    sp.add_argument("action", choices=["new", "list", "use", "show", "verify", "export", "import"])
    sp.add_argument("name", nargs="?", help="case name; for import the archive file")
    sp.add_argument("--name", dest="as_name", metavar="N", help="import: name of the new case")
    sp.add_argument("--format", choices=["archive", "csv", "graphml", "stix", "geojson"], default="archive",
                    help="export: archive (the whole case, for import) or its data in an open format")
    sp.add_argument("--title", help="free text, any script (new: the name may then be left out)")
    sp.add_argument("--desc")
    sp.add_argument("--scope", help="comma separated domains / IPs / CIDRs")
    sp.add_argument("-o", "--output")

    for name, fn, arg in (("run", cmd_run, "input"), ("pivot", cmd_pivot, "entity_id")):
        sp = cmd(name, fn, f"{name} modules", js=True, case=True)
        sp.add_argument(arg)
        sp.add_argument("-m", "--modules", help="comma separated module names")
        if name == "run":
            sp.add_argument("--type", metavar="T", help="input type instead of detection, e.g. organization")
        sp.add_argument("--country", metavar="CC", help="country of a phone number without +code, e.g. KR")
        sp.add_argument("--direct", action="store_true", help="allow direct requests to the target")
        sp.add_argument("--active", action="store_true", help="allow active collection (scope + TTY)")

    sp = cmd("watch", cmd_watch, "check an entity again and see what changed", js=True, case=True)
    sp.add_argument("action", choices=["add", "list", "rm", "run", "changes", "auto"])
    sp.add_argument("arg", nargs="?", help="add: entity id; rm, run, changes: number; auto: on|off|status")
    sp.add_argument("-m", "--modules", help="add: comma separated passive modules (default: those that gave "
                    "something in the last run)")
    sp.add_argument("--every", choices=["manual", "daily", "weekly"], default="manual",
                    help="add: how often the automatic check looks (see `osint watch auto`)")
    sp.add_argument("--since", metavar="WHEN", help="changes: 7d, 12h or a date")
    sp.add_argument("--limit", type=int, default=500)
    sp.add_argument("--due", action="store_true", help="run: every daily or weekly watch whose time has come")
    sp.add_argument("--all-cases", action="store_true", help="run --due: in all cases")
    sp = cmd("findings", cmd_findings, "key findings of the case (list / confirm / reject / reopen)", js=True,
             case=True)
    sp.add_argument("action", nargs="?", choices=["list", "confirm", "reject", "reopen"], default="list")
    sp.add_argument("id", nargs="?")
    sp = cmd("entities", cmd_entities, "list entities with their key attributes", js=True, case=True)
    sp.add_argument("--type")
    sp.add_argument("--q", help="part of the value")
    sp.add_argument("--limit", type=int, default=1000)
    cmd("show", cmd_show, "one entity: attributes, links, evidence, notes", js=True,
        case=True).add_argument("entity_id")
    sp = cmd("note", cmd_note, "add a note to an entity", case=True)
    sp.add_argument("entity_id")
    sp.add_argument("text")

    sp = cmd("graph", cmd_graph, "export the case graph", case=True)
    sp.add_argument("--format", choices=["json", "dot"], default="json")
    sp = cmd("report", cmd_report, "write a case report", case=True)
    sp.add_argument("--format", choices=["html", "md", "json"], default="html")
    sp.add_argument("--lang", choices=["en", "ko"], default="en", help="language of the headings")
    sp.add_argument("-o", "--output")

    sp = cmd("approvals", cmd_approvals, "list / approve / deny AI requests", js=True, case=True)
    sp.add_argument("action", choices=["list", "approve", "deny"])
    sp.add_argument("id", nargs="?")
    sp.add_argument("--status", choices=["pending", "approved", "denied"])

    sp = cmd("tools", cmd_tools, "external tools from tools.lock.json", js=True)
    sp.add_argument("action", choices=["list", "install", "verify"])
    sp.add_argument("name", nargs="?")
    sp = cmd("net", cmd_net, "network mode (Tor / LAN)")
    sp.add_argument("action", choices=["status", "tor", "lan"])
    sp.add_argument("value", nargs="?")
    cmd("doctor", cmd_doctor, "self-test", js=True)
    sp = cmd("update", cmd_update, "update OS, catalog and run a vulnerability scan")
    sp.add_argument("--check", action="store_true")
    sp.add_argument("--data", action="store_true", help="install the latest signed data pack")
    sp = cmd("data", cmd_data, "local data lists: status, or download the sanctions lists", js=True)
    sp.add_argument("action", choices=["status", "update"])
    sp.add_argument("what", nargs="?", choices=["sanctions"])
    sp = cmd("security", cmd_security, "weekly security watch report (CVE/KEV/EPSS/CWE)", js=True)
    sp.add_argument("--all", action="store_true", help="also list low-priority (P4) findings")
    sp.add_argument("--brief", action="store_true", help="one line if P1/P2 findings need attention")
    sp = cmd("ai", cmd_ai, "AI provider setup / start an AI agent CLI as osint-ai")
    sp.add_argument("action", choices=["setup", "claude", "codex"])
    sp.add_argument("provider", nargs="?", choices=["claude", "codex", "grok", "ollama"])
    sp = cmd("keys", cmd_keys, "data-source API keys in the OS keyring (list / set / rm)", js=True)
    sp.add_argument("action", choices=["list", "set", "rm"])
    sp.add_argument("name", nargs="?", help="key name (the value is read from a prompt or stdin)")
    cmd("studio", cmd_studio, "start the GUI")
    return p


def _needs_name(a: argparse.Namespace) -> bool:
    return a.command == "case" and not a.name and (a.action in ("use", "import")
                                                   or a.action == "new" and not a.title)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    a = parser.parse_args(argv)
    if _needs_name(a) or (a.command == "catalog" and a.action in ("search", "show") and not a.arg):
        parser.error(f"{a.command} {a.action}: missing argument")
    try:
        return int(a.func(a))
    except PermissionError as e:
        err(f"denied: {e}")
        return EXIT_DENIED
    except (CaseNotFound, LookupError, FileNotFoundError) as e:
        err(str(e.args[0]) if e.args else str(e))
        return EXIT_NOT_FOUND
    except (InvalidCaseName, ValueError, KeyError, TypeError, FileExistsError) as e:
        err(str(e))
        return EXIT_USAGE
    except BrokenPipeError:         # `osint ... | head`
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
        return 128 + signal.SIGPIPE
    except sqlite3.OperationalError as e:
        hint = {"database is locked": "another program is writing to this case; try again",
                "database or disk is full": "the disk is full"}.get(str(e), "")
        err(f"case database: {e}" + (f" ({hint})" if hint else ""))
        return EXIT_PARTIAL
    except (OSError, sqlite3.Error, RuntimeError) as e:      # disk full, damaged case, no zstd
        err(str(e) or type(e).__name__)
        return EXIT_PARTIAL
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
