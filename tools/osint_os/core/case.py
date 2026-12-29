"""A case: directory + SQLite store + evidence files + runtime (backs osint_os.api.Case)."""
from __future__ import annotations

import contextlib
import hashlib
import os
import re
import shutil
import sqlite3
import stat
import tempfile
import time
import unicodedata
from collections.abc import AsyncIterator, Callable, Iterator, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..config import Config, load_config
from . import ocr_langs
from .detect import INVISIBLE, detect, file_extension, mask_sensitive, sensitive_kind, typed_value
from .entities import ENTITY_TYPES, Entity
from .errors import CaseNotFound, CaseUnavailable, InvalidCaseName, SensitiveInput
from .evidence import EvidenceFiles
from .fsutil import ensure_private_dir
from .module import Module, RunEvent
from .places import near_value
from .scope import parse_scope
from .store import IMPORTED, Store

if TYPE_CHECKING:          # httpx / dnspython load lazily (fast `osint --version`, review P-7)
    import httpx

    from .runtime import Runtime

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
MAX_TITLE = 120
RESOLVER_ACTORS = frozenset({"cli", "gui"})
MAX_NOTE = 100_000
#: setting: the AI that wrote the description (``case_create``). Older versions read the case as before
DESCRIPTION_BY = "description_by"
_AI_ACTOR = re.compile(rf"(?:{IMPORTED})?(?:ai|mcp):[a-z0-9][a-z0-9._-]{{0,31}}")


def by_ai(actor: Any) -> bool:
    return isinstance(actor, str) and _AI_ACTOR.fullmatch(actor) is not None


def validate_name(name: str) -> str:
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise InvalidCaseName(f"invalid case name {name!r}: use up to 64 small letters a-z, digits, dot, - "
                              "and _, beginning with a letter or digit; other scripts such as Korean go into "
                              "the title (--title)")
    return name


def cases_root(config: Config | None = None) -> Path:
    env = os.environ.get("OSINT_CASES_DIR", "").strip()
    if env:
        return Path(env).expanduser()
    cfg = config or load_config()
    return Path(cfg.cases_dir).expanduser() if cfg.cases_dir else Path.home() / "cases"


def may_have_db(folder: Path) -> bool:
    """False only when there is certainly no case in it: one that must not be read is still one."""
    try:
        return stat.S_ISREG(os.stat(folder / "case.db").st_mode)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True


def clean_title(v: Any) -> str:
    """One line without control, direction-changing or invisible characters."""
    text = "" if v is None else str(v).translate(INVISIBLE)
    no_control = (" " if unicodedata.category(c) in ("Cc", "Zl", "Zp") else c for c in text)
    title = mask_sensitive(" ".join("".join(no_control).split()))     # often made from a file name
    if len(title) > MAX_TITLE:
        raise ValueError(f"case title longer than {MAX_TITLE} characters")
    return title


def generated_names() -> Iterator[str]:
    day = time.strftime("%Y%m%d")
    return (f"case-{day}-{n}" for n in range(1, 10_000))


#: What only the investigator turns on, and what it lets an AI do.
AI_CONSENTS = {"ai_web": "open web pages", "ai_images": "see the pictures of a case"}


def _clean_settings(kw: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in kw.items():
        if k == "description":
            out[k] = str(v)[:10_000]
        elif k == "title":
            out[k] = clean_title(v)
        elif k == "scope":
            out[k] = parse_scope(v.split(",") if isinstance(v, str) else list(v or []))
        elif k in ("allow_external_llm", *AI_CONSENTS):
            if not isinstance(v, bool):
                raise TypeError(f"{k} must be a bool")
            out[k] = v
        elif k == ocr_langs.KEY:
            out[k] = ocr_langs.clean(v)
        else:
            raise KeyError(f"unknown case setting {k!r}")
    return out


_IMAGE_SUFFIXES = frozenset({".jpg", ".jpeg", ".png", ".gif", ".webp", ".tif", ".tiff", ".heic",
                              ".heif", ".bmp", ".avif"})


_LOCAL_PREFIXES = ("/", "./", "../", "~/", "file:")
_NOT_A_PATH = re.compile(r"^///[^\W\d_]+(?:\.[^\W\d_]+){2}$")      # what3words: ///filled.count.soap
_OPTIONS = {"phone_country": re.compile(r"^[A-Z]{2}$")}


def looks_like_local_path(text: str) -> bool:
    """True if ``text`` uses the explicit local-path syntax accepted by ``local_file_entity``
    (whether or not the file exists)."""
    return str(text).strip().startswith(_LOCAL_PREFIXES)


def local_file_entity(text: str) -> Entity | None:
    """``osint run ./photo.jpg``: an explicit local path (``/``, ``./``, ``../``, ``~/`` or
    ``file:`` prefix) naming an existing regular file becomes a ``file`` / ``image`` entity whose
    ``attrs["path"]`` the media modules read (read-only, size-capped, never uploaded)."""
    t = text.strip()
    if t.startswith("file:"):
        t = t[5:]
    elif not t.startswith(("/", "./", "../", "~/")):
        return None
    if not t or "\x00" in t or len(t) > 4096:
        return None
    p = Path(os.path.realpath(os.path.expanduser(t)))
    if not p.is_file():
        return None
    if str(p).startswith(("/proc/", "/sys/", "/dev/", "/run/")):
        raise ValueError(f"refusing to read {p}")
    # the name goes into ids, the audit log, reports and AI answers: no identity numbers there
    ent = Entity(type="image" if p.suffix.lower() in _IMAGE_SUFFIXES else "file",
                 value=mask_sensitive(p.name))
    ent.attrs["path"] = str(p)
    return ent


_SENSITIVE_WORDS = {"kr_rrn": "a Korean resident registration number",
                    "us_ssn": "a US social security number",
                    "payment_card": "a payment card number"}


class LocalFileDenied(PermissionError):
    """A local-path input from a caller that may not read local files (the AI gateway)."""


def clean_options(options: Mapping[str, Any] | None) -> dict[str, str]:
    """Run options are a closed set: ``phone_country`` (ISO-3166 alpha-2)."""
    out: dict[str, str] = {}
    for k, v in (options or {}).items():
        if v is None:
            continue
        if k not in _OPTIONS:
            raise ValueError(f"unknown run option {str(k)[:40]!r}")
        out[k] = str(v).strip().upper()
        from ..modules.person.phone import country_code  # late: loads the modules

        if not _OPTIONS[k].fullmatch(out[k]) or country_code(out[k]) is None:
            raise ValueError(f"invalid {k} {str(v)[:20]!r} (two-letter country code, e.g. KR)")
    return out


def _explicit_file(text: str, type_: str | None) -> Entity:
    """A file entity for the local-path syntax, or for a type chosen as file/image."""
    ent = local_file_entity(text if looks_like_local_path(text) else "./" + text.strip())
    if ent is None:
        raise FileNotFoundError(f"file not found: {text.strip()[:300]}")
    if type_ is not None:
        ent.type = type_
    return ent


def _resolve_local(text: str, type_: str | None) -> Entity | None:
    """File input of the investigator, or None when ``text`` is not about a file."""
    if type_ in ("file", "image"):
        return _explicit_file(text, type_)
    if type_ is not None:
        return None
    if looks_like_local_path(text) and not _NOT_A_PATH.match(text.strip()):
        return _explicit_file(text, None)
    # "report.pdf" or "photos/a.jpg" without "./": a file if there is one, never a domain lookup
    if file_extension(text) and "://" not in text:
        return local_file_entity("./" + text.strip())
    return None


def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while block := fh.read(1 << 20):
            h.update(block)
    return h.hexdigest()


def resolve_input(text: str, *, allow_local_files: bool = False, type: str | None = None) -> Entity:
    """The single resolver for run inputs, shared by ``Case.run`` and the AI gateway policy.

    ``type`` (chosen by the investigator) replaces detection; a value that does not fit it raises
    InvalidEntity. Input with an identity or payment number needs such a choice and is always
    refused for callers that do not act for a human.

    Local files (``/``, ``./``, ``../``, ``~/``, ``file:``) are only accepted when the caller acts
    for the human investigator (CLI, Studio). Without ``allow_local_files`` every input in the
    local-path syntax is refused, whether or not the file exists, so the refusal is not a
    file-existence oracle.
    """
    text = str(text)
    if type is not None and type not in ENTITY_TYPES:
        raise ValueError(f"unknown entity type {type[:40]!r}")
    if allow_local_files:
        ent = _resolve_local(text, type)
        if ent is not None:
            return ent
    elif looks_like_local_path(text):
        raise LocalFileDenied("local file paths are only accepted from the investigator "
                              "(osint CLI or OSINT Studio), not from AI clients")
    kind = sensitive_kind(text)
    if kind and (type is None or not allow_local_files):
        raise SensitiveInput(f"this looks like {_SENSITIVE_WORDS[kind]}: nothing was looked up or stored. "
                             "If that is wrong, choose the type yourself (--type)")
    if type is not None:
        return Entity(type=type, value=typed_value(type, text))
    cands = detect(text)
    if not cands:
        raise ValueError("empty or unsupported input")
    return Entity(type=cands[0]["type"], value=cands[0]["value"])


def missing_file(text: str) -> bool:
    """Is it the bare name of a file (``contract_kim.pdf``) that is not here? Such a name must not go out as a
    search word or a domain name. ``example.com/a.pdf`` and ``kim@example.md`` are something else."""
    if "://" in text or not file_extension(text) or _resolve_local(text, None) is not None:
        return False
    return next((c["type"] for c in detect(text)), "") in ("keyword", "domain", "username", "person",
                                                           "organization")


async def _sha256_of(path: str) -> str:
    import asyncio  # not at the top: slows every start of the CLI
    return await asyncio.to_thread(file_sha256, path)


class Case:
    def __init__(self, path: Path, *, config: Config | None = None,
                 registry: Mapping[str, type[Module]] | None = None,
                 transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.name = validate_name(path.name)
        self.path = path
        self.config = config or load_config()
        self.registry = registry
        self.transport = transport
        self.store = Store(path / "case.db", must_exist=True)
        self.files = EvidenceFiles(path / "evidence", self.config.evidence_max_bytes)

    # ----------------------------------------------------------------- lifecycle
    @classmethod
    def create(cls, root: Path, name: str | None = None, *, title: str = "", description: str = "",
               scope: list[str] | None = None, allow_external_llm: bool = False,
               actor: str = "system", **kw: Any) -> Case:
        """Without ``name`` the folder is called ``case-YYYYMMDD-n``; ``title`` is free text."""
        if name is None:
            for name in generated_names():
                try:
                    return cls.create(root, name, title=title, description=description, scope=scope,
                                      allow_external_llm=allow_external_llm, actor=actor, **kw)
                except FileExistsError:
                    continue
            raise FileExistsError("no free case name left for today")
        validate_name(name)
        ensure_private_dir(root)
        path = root / name
        if path.exists() or path.is_symlink():
            raise FileExistsError(f"case {name!r} already exists")
        settings = _clean_settings({"title": title, "description": description, "scope": scope or [],
                                    "allow_external_llm": allow_external_llm})
        settings["created"] = time.time()
        if settings["description"] and by_ai(actor):
            settings[DESCRIPTION_BY] = actor
        # Built beside the final place and renamed when complete: nobody ever opens a half-made case,
        # and a full disk leaves nothing behind.
        tmp = Path(tempfile.mkdtemp(prefix=".new-", dir=root))
        try:
            for sub in ("evidence", "reports", "exports"):
                ensure_private_dir(tmp / sub)
            store = Store(tmp / "case.db")
            try:
                store.set_settings(settings)
                store.audit_append(actor, "case.create", {"name": name, **settings})
            finally:
                store.close()
            try:
                os.rename(tmp, path)
            except OSError as e:
                if path.exists():
                    raise FileExistsError(f"case {name!r} already exists") from e
                raise
        except BaseException:
            shutil.rmtree(tmp, ignore_errors=True)
            raise
        return cls(path, **kw)

    @classmethod
    def open(cls, root: Path, name: str, **kw: Any) -> Case:
        validate_name(name)
        path = root / name
        if path.is_symlink() or not may_have_db(path):
            raise CaseNotFound(f"no case named {name!r} in {root}")
        case = cls(path, **kw)
        from .removal import tidy
        tidy(root)
        tidy(path, case=True)
        with contextlib.suppress(sqlite3.OperationalError, CaseUnavailable):    # read-only, or disk full
            case.store.mark_interrupted(wait=False)
        return case

    def close(self) -> None:
        self.store.close()

    def __enter__(self) -> Case:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ----------------------------------------------------------------- settings / audit
    @property
    def settings(self) -> dict[str, Any]:
        raw = self.store.settings()
        return {"title": raw.get("title", ""), "description": raw.get("description", ""),
                # the AI that wrote it, "" when the investigator did
                DESCRIPTION_BY: by if by_ai(by := raw.get(DESCRIPTION_BY)) else "",
                "scope": raw.get("scope", []),
                "allow_external_llm": bool(raw.get("allow_external_llm", False)),
                "ai_web": raw.get("ai_web") is True,    # an AI may open web pages without asking each time
                # 1.3.0: was it said, when that was allowed, that the AI also sees pictures of these pages?
                "ai_web_pictures": raw.get("ai_web") is True and raw.get("ai_web_pictures") is True,
                # 1.4.0: was it said that Claude searches in Studio's chat, and that each search costs?
                "ai_web_search": raw.get("ai_web") is True and raw.get("ai_web_search") is True,
                # 1.7.0: the same for OpenAI, which the question did not name before
                "ai_web_search_openai": raw.get("ai_web") is True and raw.get("ai_web_search_openai") is True,
                "ai_images": raw.get("ai_images") is True,      # an AI may see the pictures of the case
                "created": raw.get("created", 0.0),
                ocr_langs.KEY: raw.get(ocr_langs.KEY) or list(ocr_langs.DEFAULT),
                "imported": raw.get("imported")}    # None | {at, sha256, missing_evidence}

    def update_settings(self, **kw: Any) -> None:
        actor = str(kw.pop("actor", "cli"))
        clean = _clean_settings(kw)
        if clean.get("title") == "":
            raise ValueError("a case title needs 1 to 120 visible characters")
        asked = [what for key, what in AI_CONSENTS.items() if key in clean]
        if asked and actor not in RESOLVER_ACTORS:
            self.store.audit_append(actor, "case.update_settings", clean, "denied: actor")
            raise PermissionError(f"only the investigator may let an AI {' or '.join(asked)}")
        if "ai_web" in clean:       # who is asked now is told of the pictures and of paid searches, too
            clean |= dict.fromkeys(("ai_web_pictures", "ai_web_search", "ai_web_search_openai"),
                                   clean["ai_web"])
        now = self.settings
        if now[DESCRIPTION_BY] and clean.get("description", now["description"]) != now["description"]:
            clean[DESCRIPTION_BY] = ""
        self.store.set_settings(clean)
        self.store.audit_append(actor, "case.update_settings", clean)

    def audit_event(self, actor: str, action: str, params: dict[str, Any], result: str = "ok") -> None:
        self.store.audit_append(actor, action, params, result)

    def audit(self, *, limit: int = 500) -> list[dict[str, Any]]:
        return self.store.audit_rows(limit)

    def verify_audit(self) -> tuple[bool, str]:
        if self.store.count("audit") == 0:      # every case begins with a case.create entry
            return False, "the audit log is empty"
        return self.store.verify_audit()

    def verify_evidence(self) -> list[tuple[str, str]]:
        """(sha256, problem) of every evidence file that is missing, changed or not in the database."""
        known = {e["sha256"] for e in self.evidence()}
        bad = [(sha, "missing or modified") for sha in sorted(known) if not self.files.verify(sha)]
        return bad + [(sha, "not listed in the case") for sha in self.files.stored() if sha not in known]

    def verify_database(self) -> list[str]:
        """What is wrong in the database itself, [] when it is whole."""
        return self.store.problems()

    def findings(self) -> list[dict[str, Any]]:
        from .findings import findings
        return findings(self)

    def set_finding_status(self, finding_id: str, status: str, actor: str) -> dict[str, Any]:
        from .findings import set_status
        return set_status(self, finding_id, status, actor)

    # ----------------------------------------------------------------- graph data
    def entities(self, *, type: str | None = None, q: str | None = None,
                 limit: int = 1000, offset: int = 0) -> list[dict[str, Any]]:
        return self.store.list_entities(type=type, q=q, limit=limit, offset=offset)

    def count_entities(self, q: str | None = None, type: str | None = None) -> int:
        return self.store.count_entities(q, type)

    def entity(self, entity_id: str) -> dict[str, Any] | None:
        ent = self.store.get_entity(entity_id)
        if ent is None:
            return None
        ent["relations"] = self.store.relations(entity_id)
        ent["evidence"] = self.store.evidence(entity_id)
        ent["notes"] = self.store.notes(entity_id)
        if ent["type"] == "geo" and (town := near_value(ent["value"])):
            ent["near"] = town          # looked up now, not kept: never what a file or an imported case says
        return ent

    def relations(self) -> list[dict[str, Any]]:
        return self.store.relations()

    def graph(self, *, roles: bool = False) -> dict[str, Any]:
        """``roles``: an edge whose relation has one also carries it (registrar, registrant, ...)."""
        entities, relations = self.store.graph_rows()
        nodes = [{"data": {"id": i, "label": value, "type": type_, "trust": trust}}
                 for i, value, type_, trust in entities]
        edges = [{"data": {"id": i, "source": src, "target": dst, "kind": kind, "label": kind,
                           **({"role": role} if roles and role else {})}}
                 for i, src, dst, kind, role in relations]
        return {"nodes": nodes, "edges": edges}

    def evidence(self) -> list[dict[str, Any]]:
        return self.store.evidence()

    def sent_evidence(self) -> Callable[[Mapping[str, Any]], bool]:
        """A function that tells whether a row of evidence came with the archive this case was made of. A case
        that an older version has imported has no marks: there only what is dated between the import and now
        is ours."""
        settings, now = self.store.settings(), time.time()
        came = settings.get("imported")
        since = came.get("at", 0) if isinstance(came, dict) and not settings.get("evidence_marked") else None
        return lambda ev: ev["note"].startswith(IMPORTED) or since is not None and not (
            since <= ev["retrieved_at"] <= now)

    def frame_path(self, entity: Mapping[str, Any]) -> Path | None:
        """The stored picture of a frame that ``media.frames`` took out of a video, or the picture or document
        that an AI took from a web page (``web.page``, ai/files.py). Such an item has no file
        of its own. It is found by the evidence of this case, never by an attribute: every module that looks
        at the frame writes some of those, and an imported case can say anything. A picture that was made here
        comes before one of the sender, whatever its date; one that was replaced on disk is not shown."""
        if entity["type"] not in ("image", "file") or entity["attrs"].get("path"):
            return None
        root = (self.path / "evidence").resolve()
        rows = [ev for ev in reversed(self.store.evidence(entity["id"]))        # the newest first
                if ev["module"] == "web.page" or ev["module"] == "media.frames"
                and ev["content_type"] == "image/jpeg" and entity["type"] == "image"]
        for ev in sorted(rows, key=self.sent_evidence()):
            path = self.files.path_for(ev["sha256"])
            if not path.resolve().is_relative_to(root) or not self.files.unchanged(ev["sha256"]):
                continue
            with path.open("rb") as fh:
                head = fh.read(3)
            if head == b"\xff\xd8\xff" or ev["module"] == "web.page":
                return path
        return None

    def evidence_path(self, sha256: str) -> Path:
        path = self.files.path_for(sha256)
        if not path.is_file():
            raise FileNotFoundError(f"no evidence {sha256}")
        return path

    def timeline(self) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for r in self.store.runs():
            more = ("watch_id", "changes", "not_checked", "reason")
            again = {k: r["stats"][k] for k in more if k in r["stats"]}
            items.append({"ts": r["started"], "kind": "run", "run_id": r["id"], "actor": r["actor"],
                          "input": r["input"], "status": r["status"], "level_max": r["level_max"], **again})
        for a in self.store.audit_rows(limit=1_000_000):
            if a["action"].startswith("module."):
                p = a["params"]
                items.append({"ts": a["ts"], "kind": a["action"], "run_id": p.get("run_id"),
                              "module": p.get("module"), "message": p.get("message", ""),
                              "code": p.get("code", "")})
        for e in self.store.evidence():
            items.append({"ts": e["retrieved_at"], "kind": "evidence", "sha256": e["sha256"],
                          "module": e["module"], "url": e["url"]})
        for n in self.store.notes():
            items.append({"ts": n["ts"], "kind": "note", "entity_id": n["entity_id"], "actor": n["actor"]})
        return sorted(items, key=lambda x: x["ts"])

    def add_note(self, entity_id: str, text: str, actor: str) -> None:
        if self.store.get_entity(entity_id) is None:
            raise LookupError(f"no entity {entity_id!r}")
        text = str(text)[:MAX_NOTE]
        self.store.add_note(entity_id, text, actor)
        self.store.audit_append(actor, "note.add",
                                {"entity_id": mask_sensitive(entity_id), "chars": len(text)})

    def ai_summary(self, *, earlier: bool = False) -> dict[str, Any] | None:
        """What an AI wrote last about the state of the investigation: ``{text, sources, actor, ts}``. It is
        no note and no finding. ``earlier``: also the ones that it has replaced."""
        from . import ai_summary
        return ai_summary.read(self.store, earlier=earlier)

    def write_ai_summary(self, text: str, sources: list[str], *, actor: str) -> dict[str, Any]:
        from . import ai_summary
        return ai_summary.write(self.store, text, sources, actor)

    def remove_ai_summary(self, *, actor: str) -> bool:
        from . import ai_summary
        return ai_summary.remove(self.store, actor)

    def remove_entity(self, entity_id: str, *, actor: str) -> dict[str, Any]:
        """Take an item out of the case: ``{relations, notes, evidence, files, wiped}`` (core/removal.py)."""
        from .removal import remove_entity
        return remove_entity(self, entity_id, actor)

    # ----------------------------------------------------------------- runs
    def _runtime(self, options: Mapping[str, Any] | None = None) -> Runtime:
        from .runtime import Runtime
        return Runtime(case_name=self.name, store=self.store, files=self.files, config=self.config,
                       case_settings=self.settings, registry=self.registry, transport=self.transport,
                       options=clean_options(options))

    async def run(self, text: str, *, modules: list[str] | None = None, level_max: str = "passive",
                  actor: str = "cli", run_id: str | None = None, allow_local_files: bool = False,
                  type: str | None = None, vouched: bool = True,
                  options: Mapping[str, Any] | None = None) -> AsyncIterator[RunEvent]:
        """Run modules on ``text``. ``allow_local_files=True`` only for callers acting for the
        human investigator (CLI, Studio); the AI gateway never sets it. ``type`` replaces
        detection. A run without a module to run ends with status ``nothing_to_run``."""
        runtime = self._runtime(options)
        ent = resolve_input(str(text), allow_local_files=allow_local_files, type=type)
        shown = str(text)
        if "path" in ent.attrs:
            ent.attrs["sha256"] = await _sha256_of(ent.attrs["path"])
            shown = mask_sensitive(shown)
        gen = runtime.run(ent, input_text=shown, modules=modules, level_max=level_max,
                                  actor=actor, run_id=run_id, vouched=vouched)
        async with contextlib.aclosing(gen):     # closing us must close (and cancel) the run
            async for ev in gen:
                yield ev
                if ev.kind == "started" and shown != str(text):
                    yield RunEvent(kind="log", run_id=ev.run_id, ts=ev.ts, data={
                        "level": "warning", "message": "the file name holds an identity or payment number; "
                        "it is shown starred out here. Rename the file before you pass it on"})

    async def pivot(self, entity_id: str, *, modules: list[str] | None = None,
                    level_max: str = "passive", actor: str = "cli", allow_local_files: bool = False,
                    vouched: bool = True,
                    options: Mapping[str, Any] | None = None) -> AsyncIterator[RunEvent]:
        d = self.store.get_entity(entity_id)
        if d is None:
            raise LookupError(f"no entity {entity_id!r}")
        attrs = dict(d["attrs"])
        if allow_local_files and (frame := self.frame_path(d)):
            attrs |= {"path": str(frame), "sha256": frame.name}
        if not allow_local_files:
            attrs.pop("path", None)     # AI callers never make modules read local files
        elif attrs.get("sha256") and os.path.isfile(attrs.get("path") or ""):
            if await _sha256_of(attrs["path"]) != attrs["sha256"]:
                raise ValueError(f"{attrs['path']} has changed since it was added; add it again")
        ent = Entity(type=d["type"], value=d["value"], attrs=attrs, sources=d["sources"],
                     tags=d["tags"], first_seen=d["first_seen"], last_seen=d["last_seen"], trust=d["trust"])
        gen = self._runtime(options).run(ent, input_text=entity_id, modules=modules, level_max=level_max,
                                  actor=actor, seed=False, vouched=vouched)
        async with contextlib.aclosing(gen):
            async for ev in gen:
                yield ev

    # ----------------------------------------------------------------- watches (core/watch.py)
    def watches(self) -> list[dict[str, Any]]:
        from . import watch
        return watch.watches(self.store)

    def add_watch(self, entity_id: str, *, modules: list[str] | None = None, every: str = "manual",
                  actor: str) -> dict[str, Any]:
        from . import watch
        from .runtime import default_registry
        registry = self.registry if self.registry is not None else default_registry()
        return watch.add(self.store, registry, entity_id, modules, every, actor)

    def watch_sources(self, entity_id: str) -> list[dict[str, Any]]:
        """{module, resolves_target, chosen, why} for every module ever run on the entity; ``chosen`` is what
        ``add_watch`` takes without ``modules``."""
        from . import watch
        from .runtime import default_registry
        registry = self.registry if self.registry is not None else default_registry()
        return watch.sources(self.store, registry, entity_id)

    def gone(self) -> dict[str, dict[str, Any]]:
        """id of an entity or relation -> {since, module, watch_id} for what is no longer shown."""
        from . import watch
        return watch.gone(self.store)

    def watch_checks(self) -> dict[str, dict[str, int]]:
        """run id -> {changes, first, missed} of the runs that were checks of a watch (the newest 1000)."""
        from . import watch
        return watch.checks(self.store)

    def remove_watch(self, watch_id: int, *, actor: str) -> bool:
        from . import watch
        return watch.remove(self.store, watch_id, actor)

    async def run_watch(self, watch_id: int, *, actor: str,
                        run_id: str | None = None) -> AsyncIterator[RunEvent]:
        from . import watch
        async with contextlib.aclosing(watch.check(self, watch_id, actor=actor, run_id=run_id)) as gen:
            async for ev in gen:
                yield ev

    def changes(self, *, since: float = 0.0, watch_id: int | None = None,
                limit: int = 500) -> list[dict[str, Any]]:
        from . import watch
        return watch.changes(self.store, since, watch_id, limit)

    def mark_changes_seen(self, up_to: int, *, watch_id: int | None = None) -> None:
        """For the human front ends: ``up_to`` is the id of the newest change that was shown."""
        from . import watch
        watch.mark_seen(self.store, up_to, watch_id)

    # ----------------------------------------------------------------- outputs
    def report(self, fmt: str = "html", *, out: Path | None = None, lang: str = "en",
               options: Mapping[str, Any] | None = None) -> Path:
        """Write a report. ``options``: ``{title, author, summary, sections[], appendix[], mask[]}``; a key
        that is left out has the value of the draft. Unknown keys and values: ValueError."""
        from .report import write_report
        path, facts = write_report(self, fmt, out, lang, options)
        self.store.audit_append("system", "report.generate", {"format": fmt, "path": str(path), **facts})
        return path

    def report_draft(self) -> dict[str, Any]:
        """The options of the next report, complete: also the keys that nobody has set yet."""
        from . import report_options
        return report_options.draft(self.store)

    def save_report_draft(self, options: Mapping[str, Any]) -> None:
        """A key that is left out keeps its value. Not in the audit log: it is written while the investigator
        types. What was handed over is there: ``report.generate`` has the options and the SHA-256."""
        from . import report_options
        report_options.save(self.store, options)

    def export(self, out: Path) -> Path:
        from .export import export_case
        path = export_case(self, out)
        self.store.audit_append("system", "case.export", {"path": str(path)})
        return path

    def export_data(self, fmt: str, out: Path) -> Path:
        """The data in an open format: csv | graphml | stix | geojson."""
        from .export_formats import export_data
        path = export_data(self, fmt, out)
        self.store.audit_append("system", "case.export", {"path": str(path), "format": fmt})
        return path

    # ----------------------------------------------------------------- approvals
    def create_approval(self, *, actor: str, tool: str, args: dict[str, Any],
                        reason: str = "") -> dict[str, Any]:
        return self.store.create_approval(str(actor), str(tool)[:200], dict(args), str(reason))

    def approvals(self, status: str | None = None) -> list[dict[str, Any]]:
        return self.store.approvals(status)

    def get_approval(self, approval_id: str) -> dict[str, Any] | None:
        return self.store.get_approval(approval_id)

    def resolve_approval(self, approval_id: str, approve: bool, actor: str) -> dict[str, Any]:
        if actor not in RESOLVER_ACTORS:
            self.store.audit_append(str(actor), "approval.resolve", {"id": approval_id}, "denied: actor")
            raise PermissionError(f"actor {actor!r} may not resolve approvals (only cli/gui)")
        return self.store.resolve_approval(approval_id, bool(approve), actor)
