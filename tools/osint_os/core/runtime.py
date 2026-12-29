"""Module runtime: selection + level/scope gating, concurrent isolated execution with timeouts,
streaming merge into the case store, RunEvents and audit entries."""
from __future__ import annotations

import asyncio
import contextlib
import logging
import re
import sqlite3
import threading
import time
import uuid
from collections.abc import AsyncIterator, Callable, Collection, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx

from ..config import Config
from . import cuts
from .backlinks import agree
from .context import RunContext
from .egress import LOCAL_SUFFIXES, EgressPolicy, is_public_ip, parse_ip_literal
from .entities import LEVEL_ORDER, Entity, Evidence, InvalidEntity, Level, LogEvent, Relation
from .errors import CaseDamaged, CaseUnavailable
from .evidence import EvidenceFiles
from .module import EgressDenied, Module, ModuleError, RunEvent
from .net import PolicyDnsResolver, PolicyHttpClient, SharedNet
from .registry import check_level, default_registry, entity_from_id, missing_bins, unavailable_reason
from .sandbox import SandboxLimits
from .scope import in_scope
from .secrets_store import lookup_secret
from .store import AI_INPUT, CHECKED_HERE, FROM_SENDER, Store, from_sender, why

if TYPE_CHECKING:
    from .watch import Given

log = logging.getLogger(__name__)
_DONE = "_done"
MAX_NOTES, NOTE_TEXT = 5, 300       # per module, kept with the run
_LEVELS = ("error", "warning", "info")
_URL_HOST = re.compile(r"(?i)https?://([^/\\\s?#]+)")
_CODE_RE = re.compile(r"[a-z][a-z0-9_]{0,39}")
# Notes that say why nothing was looked up, or that the source was asked and knows nothing.
NOT_CHECKED_CODES = frozenset({"list_missing", "list_damaged", "list_unsupported", "private_not_sent",
                               "text_too_long", "name_too_common", "picture_heic", "picture_unsupported",
                               "picture_too_big", "video_unsupported", "c2pa_draft", "not_a_name_there",
                               "chat_unsupported", "chat_archive", "other_site"})
OTHER_KIND = frozenset({"chat_unsupported", "chat_archive", "other_site"})
_PICTURE = re.compile(r"(?i)\.(jpe?g|png|gif|webp|tiff?|heic|heif|bmp|avif|svg|psd|raw|dng|cr2|nef|arw|jxl)$")
_VIDEO = re.compile(r"(?i)\.(mp4|m4v|mov|avi|mkv|webm|flv|wmv|mpe?g|3gp|ts|mts|ogv|vob)$")
NOTHING_CODES = frozenset({"no_result", "no_codes", "no_text", "not_seen_baltic", "not_heard_adsb"})


def not_meant(codes: Collection[str], name: str) -> bool:
    """The input is simply not of the kind that this check reads: a text has no video frames. Nothing is
    missing then, while a picture that cannot be read is a gap. Studio has the same rule
    (``gui/src/lib/run.js``)."""
    return bool(OTHER_KIND & set(codes)
                or "picture_unsupported" in codes and not _PICTURE.search(name)
                or "video_unsupported" in codes and not _VIDEO.search(name))


def _internal_host(host: str) -> bool:
    host = host.rstrip(".").lower()
    ip = parse_ip_literal(host)
    return not is_public_ip(ip) if ip is not None else host == "localhost" or host.endswith(LOCAL_SUFFIXES)


def internal_name(entity: Entity) -> bool:
    """Does the value name a computer of a private network? User names are not looked at: people do call
    themselves ``anna.home``. DNS modules still ask: the resolver belongs to the user's own network."""
    v = entity.value
    if entity.type == "domain":
        return _internal_host(v)
    if entity.type == "email":
        return _internal_host(v.rpartition("@")[2])
    if entity.type not in ("url", "keyword", "person", "organization"):
        return False
    hosts = [h.rpartition("@")[2] for h in _URL_HOST.findall(v)]
    hosts = [h if h.startswith("[") else h.partition(":")[0] for h in hosts]
    if any("." not in h and not h.startswith("[") for h in hosts) or v.startswith("\\\\"):
        return True             # http://intranet/, \\server\share
    if entity.type != "url":    # the path of a public address may look like anything
        words = re.split(r"[\s/\\@:,;()<>\"']+", v)
        hosts += [w for w in words if "." in w.strip(".") or w.lower() == "localhost"]
    return any(_internal_host(h.strip("[]")) for h in hosts)


RETRY = 2.0         # seconds


def _end_later(path: Path, run_id: str, end: Callable[[Store], None]) -> None:
    """The case could not be written when the run ended: disk full, or another program has the lock. Without
    this the run would count as going on until this program is closed."""
    while path.is_file():
        try:
            with contextlib.closing(Store(path, must_exist=True)) as store, store.tx() as c:
                if c.execute("SELECT 1 FROM runs WHERE id = ? AND status = 'running'", (run_id,)).fetchone():
                    end(store)
            return
        except CaseDamaged:
            return
        except (sqlite3.Error, CaseUnavailable, OSError):
            time.sleep(RETRY)


def known_without_ai(row: Mapping[str, Any]) -> bool:
    """The investigator entered it, or a module found it in something that was not an AI's own words."""
    found = bool(set(row["sources"]) - {"input", "ai"}) and not row["attrs"].get(AI_INPUT)
    return found or row["trust"] == "analyst"


class Runtime:
    def __init__(self, *, case_name: str, store: Store, files: EvidenceFiles, config: Config,
                 case_settings: Mapping[str, Any], registry: Mapping[str, type[Module]] | None = None,
                 transport: httpx.AsyncBaseTransport | None = None,
                 secret_lookup: Callable[[str], str | None] | None = None,
                 options: Mapping[str, str] | None = None) -> None:
        self.case_name = case_name
        self.store = store
        self.files = files
        self.config = config
        self.case_settings = dict(case_settings)
        self.registry = registry if registry is not None else default_registry()
        self.transport = transport
        self.options = dict(options or {})
        self._vouched = True
        base = secret_lookup or (lambda name: lookup_secret(name))
        cache: dict[str, str | None] = {}

        def cached(name: str) -> str | None:
            # one keyring (secret-tool subprocess) lookup per secret per run (a Runtime is
            # built per run by Case._runtime), not one per module and availability check
            if name not in cache:
                cache[name] = base(name)
            return cache[name]
        self.secret_lookup = cached
        self._evidence_seen: set[tuple[str, str]] = set()     # (module, sha256) of the current run
        self._found: set[str] = set()       # ids of the entities of the current run, its input included
        self._input = ""
        self._notes: dict[str, list[dict[str, str]]] = {}       # module -> what it said
        self._gave: dict[str, set[str]] = {}                    # module -> "input" and/or "more"
        self._results: list[dict[str, Any]] = []
        self._given: Given | None = None

    # ----------------------------------------------------------------- selection
    def select(self, entity: Entity, modules: list[str] | None) -> list[type[Module]]:
        if modules:
            unknown = [m for m in modules if m not in self.registry]
            if unknown:
                raise LookupError(f"unknown module(s): {', '.join(unknown)}")
            chosen = [self.registry[m] for m in dict.fromkeys(modules)]
        else:
            chosen = sorted(self.registry.values(), key=lambda m: m.name)
        return [m for m in chosen if entity.type in m.input_types]

    def _gate_active(self, entity: Entity, level_max: Level) -> None:
        if level_max != "active":
            return
        scope = self.case_settings.get("scope") or []
        if not scope:
            raise PermissionError("level 'active' requires a non-empty case scope")
        if not in_scope(entity, scope):
            raise PermissionError(f"{entity.id} is outside the case scope; 'active' refused")

    # ----------------------------------------------------------------- run
    async def run(self, entity: Entity, *, input_text: str, modules: list[str] | None = None,
                  level_max: str = "passive", actor: str = "cli", run_id: str | None = None,
                  seed: bool = True, given: Given | None = None,
                  vouched: bool = True) -> AsyncIterator[RunEvent]:
        """``given`` (watches only) is filled with what each module itself gave. ``vouched=False``: the input
        is an AI's own words, so what comes out of it and was not known before is marked ``AI_INPUT``."""
        lvl = check_level(level_max)
        self._gate_active(entity, lvl)
        selected = self.select(entity, modules)
        misfits = [m for m in dict.fromkeys(modules or []) if self.registry[m] not in selected]
        run_id = run_id or uuid.uuid4().hex
        if seed:
            entity.trust = "analyst" if actor in ("cli", "gui") else "untrusted"
            if "input" not in entity.sources:
                entity.sources.append("input")
        names = [m.name for m in selected]

        def begin() -> None:
            if seed:
                self.store.seed_entity(entity)
            self.store.start_run(run_id, actor, input_text, entity.id, lvl, names)
            self.store.audit_append(actor, "run.start", {"run_id": run_id, "input": input_text[:1000],
                                                         "entity": entity.id, "level_max": lvl,
                                                         "modules": names, "net": self._net()})
        await self.store.write(begin)       # every write of a run: the event loop never waits for the lock
        stats: dict[str, Any] = {"modules": len(selected), "errors": 0, "skipped": 0, "entities": 0,
                                 "relations": 0, "evidence": 0}
        self._evidence_seen = set()
        self._found = {entity.id}
        self._input = entity.id
        self._notes, self._gave, self._results = {}, {}, []
        self._given = given
        self._vouched = vouched
        status = "cancelled"
        queue: asyncio.Queue[tuple[str, str, Any]] = asyncio.Queue()
        shared = SharedNet(self.config, transport=self.transport)
        tasks: list[asyncio.Task[None]] = []
        try:
            yield self._ev("started", run_id, data={"entity": entity.to_dict(), "level_max": lvl,
                                                    "modules": names, "input": input_text})
            for name in misfits:
                yield self._ev("log", run_id, name, {
                    "level": "warning", "message": f"{name} does not accept input of type {entity.type}",
                    "skipped": True, "reason": f"does not accept type {entity.type}", "code": "bad_input"})
            runnable = []
            inside = internal_name(entity)
            for cls in selected:
                if inside and (cls.hosts or (cls.requires_bins and cls.level == "passive")):
                    note = "a name or address of a private network is not sent to outside services"
                    self._results.append({
                        "module": cls.name, "code": "private_not_sent", "outcome": "not_checked",
                        "notes": [{"level": "info", "message": note, "code": "private_not_sent"}]})
                    stats["skipped"] += 1
                    await self.store.write(self.store.audit_append, actor, "module.skip", {
                        "run_id": run_id, "module": cls.name, "reason": note,
                        "code": "private_not_sent"}, "skipped")
                    yield self._ev("log", run_id, cls.name, {
                        "level": "info", "message": f"skipped {cls.name}: {note}", "skipped": True,
                        "reason": note, "code": "private_not_sent"})
                    continue
                reason = self._unrunnable(cls, lvl)
                if reason and reason[0] == "module_skipped":
                    stats["skipped"] += 1
                    await self.store.write(self.store.audit_append, actor, "module.skip", {
                        "run_id": run_id, "module": cls.name, "reason": reason[1], "code": reason[2]},
                        "skipped")
                    self._results.append({"module": cls.name, "code": reason[2], "outcome": "not_checked",
                                          "notes": [{"level": "warning", "message": reason[1][:NOTE_TEXT],
                                                     "code": ""}]})
                    yield self._ev("log", run_id, cls.name, {
                        "level": "warning", "message": f"skipped {cls.name}: {reason[1]}",
                        "skipped": True, "reason": reason[1], "code": reason[2]})
                elif reason:
                    ev = await self.store.write(self._handle, run_id, actor, reason[0], cls.name,
                                                {"message": reason[1]}, stats)
                    if ev is not None:
                        yield ev
                else:
                    runnable.append(cls)
            sem = asyncio.Semaphore(self.config.concurrency)

            def sink(kind: str, module: str, data: Any) -> None:
                queue.put_nowait((kind, module, data))

            for cls in runnable:
                ctx = self._context(cls, entity, lvl, shared, sink)
                tasks.append(asyncio.create_task(self._run_module(cls, ctx, entity, sem, sink)))
            pending = len(tasks)
            while pending:
                kind, module, data = await queue.get()
                if kind == _DONE:
                    pending -= 1
                    continue
                ev = await self.store.write(self._handle, run_id, actor, kind, module, data, stats)
                if ev is not None:
                    yield ev
            status = "nothing_to_run" if not runnable else "partial" if stats["errors"] else "ok"
            yield self._ev("finished", run_id, data={"status": status, **stats})
        except Exception as e:
            status, stats["reason"] = "error", why(e)
            raise
        finally:
            try:
                for t in tasks:
                    t.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                await shared.aclose()
            finally:
                if given is not None and given.error:
                    status, stats["reason"] = "error", given.error
                await self._end(run_id, actor, status, stats, given.about if given is not None else {})

    async def _end(self, run_id: str, actor: str, status: str, stats: dict[str, Any],
                   about: Mapping[str, Any]) -> None:
        at = time.time()

        def end(store: Store) -> None:
            store.finish_run(run_id, status, {**stats, **about, "results": self._results}, at)
            store.audit_append(actor, "run.finish", {"run_id": run_id, "status": status, **stats},
                               "ok" if status == "ok" else status)
        try:
            await self.store.write(end, self.store)
        except BaseException as e:
            threading.Thread(target=_end_later, args=(self.store.path, run_id, end), daemon=True,
                             name="osint-run-end").start()
            if not isinstance(e, sqlite3.Error | CaseUnavailable | CaseDamaged):
                raise
            log.warning("the end of run %s could not be written yet: %s", run_id, e)

    def _net(self) -> str:
        """How this run reaches the network; the report says so."""
        if self.config.via_tor:
            return "tor"
        return "proxy" if self.config.proxy else "direct"

    def _unrunnable(self, cls: type[Module], lvl: Level) -> tuple[str, str, str] | None:
        if LEVEL_ORDER[cls.level] > LEVEL_ORDER[lvl]:
            return "log", f"skipped {cls.name}: level {cls.level} above run level {lvl}", "blocked"
        missing = missing_bins(cls)
        no_keys = [] if missing else [s for s in cls.requires_secrets if not self.secret_lookup(s)]
        if missing or no_keys:
            # not a failure of the run: the module is simply not usable on this system
            return ("module_skipped", unavailable_reason(missing, no_keys),
                    "not_installed" if missing else "needs_key")
        return None

    def _context(self, cls: type[Module], entity: Entity, lvl: Level, shared: SharedNet,
                 sink: Callable[[str, str, Any], None]) -> RunContext:
        policy = EgressPolicy.for_module(cls, entity, allowed_ports=self.config.allowed_ports,
                                         proxied=shared.proxied, via_proxy=shared.via_proxy)
        settings = dict(self.config.as_settings())
        settings["case"] = {k: v for k, v in self.case_settings.items() if k != "allow_external_llm"}
        settings["options"] = dict(self.options)
        settings["picture_hashes"] = self.store.picture_hashes      # asked by the module, as late as possible
        limits = SandboxLimits(max_stdout=self.config.sandbox_max_stdout,
                               max_stderr=self.config.sandbox_max_stderr,
                               extra_ro_binds=self.config.sandbox_extra_ro_binds, proxy=self.config.proxy,
                               tor=self.config.via_tor,
                               tor_strict=self.config.tor_strict)
        return RunContext(case_id=self.case_name, module=cls, level_max=lvl, settings=settings,
                          http=PolicyHttpClient(shared, policy, cls.rate_per_host),
                          dns=PolicyDnsResolver(shared, cls.name), store=self.store, files=self.files,
                          scope=list(self.case_settings.get("scope") or []), sink=sink,
                          sandbox_limits=limits, secret_lookup=self.secret_lookup)

    async def _run_module(self, cls: type[Module], ctx: RunContext, entity: Entity,
                          sem: asyncio.Semaphore, sink: Callable[[str, str, Any], None]) -> None:
        name, started, count = cls.name, time.monotonic(), 0

        def fail(message: str, code: str) -> None:
            sink("module_error", name, {"message": message, "code": code, "findings": count})

        try:
            async with sem:
                sink("module_started", name, {"level": cls.level, "timeout": cls.timeout})
                cut, said = cuts.begin(), False     # a list was cut; the module said so itself
                if isinstance(ctx.http, PolicyHttpClient):   # retry waits must fit the budget
                    ctx.http.deadline = time.monotonic() + cls.timeout
                try:
                    async with asyncio.timeout(cls.timeout):
                        agen = cls().run(ctx, entity)
                        try:
                            async for finding in agen:
                                count += 1
                                said = said or (getattr(finding, "code", "") == "partial"
                                                and not getattr(finding, "about", ()))
                                if count > self.config.max_findings_per_module:
                                    raise ModuleError("too many findings; stopped")
                                sink("finding", name, finding)
                        finally:
                            await agen.aclose()
                except TimeoutError:
                    fail(f"timed out after {cls.timeout:g}s", "timeout")
                except EgressDenied as e:
                    fail(f"blocked by the network policy: {str(e)[:1000]}", "blocked")
                except ModuleError as e:
                    fail(str(e)[:1000], e.code)
                except PermissionError as e:
                    fail(str(e)[:1000], "blocked")
                except Exception as e:  # noqa: BLE001 - isolation: one module never stops a run
                    log.exception("module %s crashed", name)
                    fail(f"{type(e).__name__}: {str(e)[:500]}", "error")
                else:
                    silent = ctx.lookup_failure()
                    if silent is not None:      # it asked, nobody answered, and it did not say so
                        fail(str(silent)[:1000], silent.code)
                    else:
                        if cut and not said:
                            sink("finding", name, LogEvent("info", f"{name}: {cuts.message(cut)}", "partial",
                                                           cuts.about(cut)))
                        sink("module_finished", name, {"findings": count,
                                                       "seconds": round(time.monotonic() - started, 3)})
        finally:
            sink(_DONE, name, None)

    # ----------------------------------------------------------------- merge
    @staticmethod
    def _ev(kind: str, run_id: str, module: str = "", data: dict[str, Any] | None = None) -> RunEvent:
        return RunEvent(kind=kind, run_id=run_id, module=module, data=data or {}, ts=time.time())

    def _handle(self, run_id: str, actor: str, kind: str, module: str, data: Any,
                stats: dict[str, Any]) -> RunEvent | None:
        if kind in ("module_started", "module_finished", "module_error"):
            if kind == "module_error":
                stats["errors"] += 1
            action = {"module_started": "module.start", "module_finished": "module.finish",
                      "module_error": "module.error"}[kind]
            self.store.audit_append(actor, action, {"run_id": run_id, "module": module, **data},
                                    "error" if kind == "module_error" else "ok")
            if kind != "module_started":
                data = {**data, **self._result(module, data, failed=kind == "module_error")}
            return self._ev(kind, run_id, module, dict(data))
        if kind in ("log", "evidence"):
            if kind == "evidence" and not self._new_evidence(module, data["sha256"], stats):
                return None
            return self._ev(kind, run_id, module, dict(data))
        if kind == "finding":
            try:
                return self._merge(run_id, module, data, stats)
            except (InvalidEntity, ValueError, TypeError) as e:
                if self._given is not None:
                    self._given.rejected.add(module)
                return self._ev("log", run_id, module, {"level": "warning",
                                                        "message": f"rejected finding: {e}"[:1000]})
        return None

    def _result(self, module: str, data: dict[str, Any], *, failed: bool) -> dict[str, Any]:
        """``outcome`` (found | nothing | not_checked | failed) and ``notes`` of a module that ended."""
        said = self._notes.get(module, [])
        codes, gave = {n["code"] for n in said}, self._gave.get(module, set())
        outcome = ("failed" if failed else "found" if "more" in gave
                   else "not_checked" if codes & NOT_CHECKED_CODES else "nothing" if codes & NOTHING_CODES
                   else "found" if gave else "nothing")
        # the most serious ones, in the order in which they were said
        kept = sorted(range(len(said)), key=lambda i: (_LEVELS.index(said[i]["level"]), i))[:MAX_NOTES]
        out = {"outcome": outcome, "notes": [said[i] for i in sorted(kept)]}
        self._results.append({"module": module, "code": str(data.get("code", "")), **out})
        return out

    def _note(self, module: str, level: str, message: str, code: str) -> None:
        said = self._notes.setdefault(module, [])
        if level in _LEVELS and (len(said) < 100 or level != "info"):
            said.append({"level": level, "message": message[:NOTE_TEXT], "code": code})
            del said[1000:]

    def _new_evidence(self, module: str, sha256: str, stats: dict[str, Any]) -> bool:
        """A module saves evidence and often also yields it: one event, one count per file."""
        if (module, sha256) in self._evidence_seen:
            return False
        self._evidence_seen.add((module, sha256))
        stats["evidence"] = len({sha for _, sha in self._evidence_seen})
        return True

    def _mark(self, f: Entity) -> None:
        f.attrs.pop(AI_INPUT, None)
        row = self.store.get_entity(f.id)
        if self._vouched:
            if row is not None and AI_INPUT in row["attrs"]:
                f.attrs[AI_INPUT] = False               # a source of its own: the mark goes
        elif row is None or not known_without_ai(row):
            f.attrs[AI_INPUT] = True

    def _merge(self, run_id: str, module: str, f: Any, stats: dict[str, Any]) -> RunEvent | None:
        if isinstance(f, Entity):
            f.trust = "untrusted"
            # attrs["path"] names a local file for the media modules; only the investigator's
            # input (Case.run with allow_local_files) may set it, never collected data.
            f.attrs.pop("path", None)
            f.attrs.pop(FROM_SENDER, None)
            f.attrs.pop(CHECKED_HERE, None)
            self._mark(f)
            if module not in f.sources:
                f.sources.append(module)
            row = self.store.upsert_entity(f)
            if self._given is not None:
                self._given.entity(module, row["id"], f.attrs)
            self._gave.setdefault(module, set()).add("input" if row["id"] == self._input else "more")
            self._found.add(row["id"])
            stats["entities"] = len(self._found) - 1    # without the input, each once
            return self._ev("entity", run_id, module, row)
        if isinstance(f, Relation):
            f.attrs.pop(CHECKED_HERE, None)
            for eid in (f.src, f.dst):
                if (known := self.store.get_entity(eid)) is not None:
                    if f.attrs.get("role") == "looks_alike" and "dhash" in from_sender(known["attrs"]):
                        f.attrs[CHECKED_HERE] = False       # compared with what an imported case says
                else:
                    stub = entity_from_id(eid)
                    if stub is None:
                        raise ValueError(f"relation endpoint {eid!r} unknown")
                    self._mark(stub)
                    stub.sources.append(module)
                    self.store.upsert_entity(stub)
            f.source = f.source or module
            stats["relations"] += 1
            self._gave.setdefault(module, set()).add("more")
            if self._given is not None:
                self._given.relation(module, f)
            return self._ev("relation", run_id, module, agree(self.store, self.store.upsert_relation(f)))
        if isinstance(f, Evidence):
            if not self.files.path_for(f.sha256).is_file():
                raise ValueError("evidence must be stored with ctx.save_evidence() first")
            f.module = module
            row = self.store.add_evidence(f)
            if not self._new_evidence(module, f.sha256, stats):
                return None
            return self._ev("evidence", run_id, module, row)
        if isinstance(f, LogEvent):
            level = f.level if f.level in ("debug", "info", "warning", "error") else "info"
            code = f.code if _CODE_RE.fullmatch(str(f.code)) else ""
            message = str(f.message)[:4000]
            self._note(module, level, message, code)
            if self._given is not None:
                self._given.note(module, level, message, code, f.about)
            return self._ev("log", run_id, module, {"level": level, "message": message,
                                                    **({"code": code} if code else {})})
        raise TypeError(f"unsupported finding type {type(f).__name__}")
