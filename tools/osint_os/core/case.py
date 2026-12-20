"""A case: directory + SQLite store + evidence files + runtime (backs osint_os.api.Case)."""
from __future__ import annotations

import contextlib
import os
import re
import time
from collections.abc import AsyncIterator, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..config import Config, load_config
from .detect import detect
from .entities import Entity
from .errors import CaseNotFound, InvalidCaseName
from .evidence import EvidenceFiles
from .fsutil import ensure_private_dir
from .module import Module, RunEvent
from .scope import parse_scope
from .store import Store

if TYPE_CHECKING:          # httpx / dnspython load lazily (fast `osint --version`, review P-7)
    import httpx

    from .runtime import Runtime

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
SETTINGS_KEYS = ("description", "scope", "allow_external_llm", "created")
RESOLVER_ACTORS = frozenset({"cli", "gui"})
MAX_NOTE = 100_000


def validate_name(name: str) -> str:
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise InvalidCaseName(f"invalid case name {name!r}: must match {NAME_RE.pattern}")
    return name


def cases_root(config: Config | None = None) -> Path:
    env = os.environ.get("OSINT_CASES_DIR", "").strip()
    if env:
        return Path(env).expanduser()
    cfg = config or load_config()
    return Path(cfg.cases_dir).expanduser() if cfg.cases_dir else Path.home() / "cases"


def _clean_settings(kw: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in kw.items():
        if k == "description":
            out[k] = str(v)[:10_000]
        elif k == "scope":
            out[k] = parse_scope(v.split(",") if isinstance(v, str) else list(v or []))
        elif k == "allow_external_llm":
            if not isinstance(v, bool):
                raise TypeError("allow_external_llm must be a bool")
            out[k] = v
        else:
            raise KeyError(f"unknown case setting {k!r}")
    return out


_IMAGE_SUFFIXES = frozenset({".jpg", ".jpeg", ".png", ".gif", ".webp", ".tif", ".tiff", ".heic",
                              ".heif", ".bmp", ".avif"})


_LOCAL_PREFIXES = ("/", "./", "../", "~/", "file:")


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
    ent = Entity(type="image" if p.suffix.lower() in _IMAGE_SUFFIXES else "file", value=p.name)
    ent.attrs["path"] = str(p)
    return ent


class LocalFileDenied(PermissionError):
    """A local-path input from a caller that may not read local files (the AI gateway)."""


def resolve_input(text: str, *, allow_local_files: bool = False) -> Entity:
    """The single resolver for run inputs, shared by ``Case.run`` and the AI gateway policy.

    Local files (``/``, ``./``, ``../``, ``~/``, ``file:``) are only accepted when the caller acts
    for the human investigator (CLI, Studio). Without ``allow_local_files`` every input in the
    local-path syntax is refused, whether or not the file exists, so the refusal is not a
    file-existence oracle.
    """
    text = str(text)
    if allow_local_files:
        ent = local_file_entity(text)
        if ent is not None:
            return ent
    elif looks_like_local_path(text):
        raise LocalFileDenied("local file paths are only accepted from the investigator "
                              "(osint CLI or OSINT Studio), not from AI clients")
    cands = detect(text)
    if not cands:
        raise ValueError("empty or unsupported input")
    return Entity(type=cands[0]["type"], value=cands[0]["value"])


class Case:
    def __init__(self, path: Path, *, config: Config | None = None,
                 registry: Mapping[str, type[Module]] | None = None,
                 transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.name = validate_name(path.name)
        self.path = path
        self.config = config or load_config()
        self.registry = registry
        self.transport = transport
        self.store = Store(path / "case.db")
        self.files = EvidenceFiles(path / "evidence", self.config.evidence_max_bytes)

    # ----------------------------------------------------------------- lifecycle
    @classmethod
    def create(cls, root: Path, name: str, *, description: str = "", scope: list[str] | None = None,
               allow_external_llm: bool = False, actor: str = "system", **kw: Any) -> Case:
        validate_name(name)
        ensure_private_dir(root)
        path = root / name
        if path.exists() or path.is_symlink():
            raise FileExistsError(f"case {name!r} already exists")
        settings = _clean_settings({"description": description, "scope": scope or [],
                                    "allow_external_llm": allow_external_llm})
        ensure_private_dir(path)
        for sub in ("evidence", "reports", "exports"):
            ensure_private_dir(path / sub)
        case = cls(path, **kw)
        settings["created"] = time.time()
        case.store.set_settings(settings)
        case.store.audit_append(actor, "case.create", {"name": name, **settings})
        return case

    @classmethod
    def open(cls, root: Path, name: str, **kw: Any) -> Case:
        validate_name(name)
        path = root / name
        if path.is_symlink() or not (path / "case.db").is_file():
            raise CaseNotFound(f"no case named {name!r} in {root}")
        return cls(path, **kw)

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
        return {"description": raw.get("description", ""), "scope": raw.get("scope", []),
                "allow_external_llm": bool(raw.get("allow_external_llm", False)),
                "created": raw.get("created", 0.0)}

    def update_settings(self, **kw: Any) -> None:
        actor = str(kw.pop("actor", "cli"))
        clean = _clean_settings(kw)
        self.store.set_settings(clean)
        self.store.audit_append(actor, "case.update_settings", clean)

    def audit_event(self, actor: str, action: str, params: dict[str, Any], result: str = "ok") -> None:
        self.store.audit_append(actor, action, params, result)

    def audit(self, *, limit: int = 500) -> list[dict[str, Any]]:
        return self.store.audit_rows(limit)

    def verify_audit(self) -> tuple[bool, str]:
        return self.store.verify_audit()

    # ----------------------------------------------------------------- graph data
    def entities(self, *, type: str | None = None, q: str | None = None,
                 limit: int = 1000) -> list[dict[str, Any]]:
        return self.store.list_entities(type=type, q=q, limit=limit)

    def entity(self, entity_id: str) -> dict[str, Any] | None:
        ent = self.store.get_entity(entity_id)
        if ent is None:
            return None
        ent["relations"] = self.store.relations(entity_id)
        ent["evidence"] = self.store.evidence(entity_id)
        ent["notes"] = self.store.notes(entity_id)
        return ent

    def relations(self) -> list[dict[str, Any]]:
        return self.store.relations()

    def graph(self) -> dict[str, Any]:
        nodes = [{"data": {"id": e["id"], "label": e["value"], "type": e["type"], "trust": e["trust"]}}
                 for e in self.store.list_entities(limit=1_000_000)]
        edges = [{"data": {"id": r["id"], "source": r["src"], "target": r["dst"], "kind": r["kind"],
                           "label": r["kind"]}} for r in self.store.relations()]
        return {"nodes": nodes, "edges": edges}

    def evidence(self) -> list[dict[str, Any]]:
        return self.store.evidence()

    def evidence_path(self, sha256: str) -> Path:
        path = self.files.path_for(sha256)
        if not path.is_file():
            raise FileNotFoundError(f"no evidence {sha256}")
        return path

    def timeline(self) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for r in self.store.runs():
            items.append({"ts": r["started"], "kind": "run", "run_id": r["id"], "actor": r["actor"],
                          "input": r["input"], "status": r["status"], "level_max": r["level_max"]})
        for a in self.store.audit_rows(limit=1_000_000):
            if a["action"].startswith("module."):
                p = a["params"]
                items.append({"ts": a["ts"], "kind": a["action"], "run_id": p.get("run_id"),
                              "module": p.get("module"), "message": p.get("message", "")})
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
        self.store.audit_append(actor, "note.add", {"entity_id": entity_id, "chars": len(text)})

    # ----------------------------------------------------------------- runs
    def _runtime(self) -> Runtime:
        from .runtime import Runtime
        return Runtime(case_name=self.name, store=self.store, files=self.files, config=self.config,
                       case_settings=self.settings, registry=self.registry, transport=self.transport)

    async def run(self, text: str, *, modules: list[str] | None = None, level_max: str = "passive",
                  actor: str = "cli", run_id: str | None = None,
                  allow_local_files: bool = False) -> AsyncIterator[RunEvent]:
        """Run modules on ``text``. ``allow_local_files=True`` only for callers acting for the
        human investigator (CLI, Studio); the AI gateway never sets it."""
        ent = resolve_input(str(text), allow_local_files=allow_local_files)
        gen = self._runtime().run(ent, input_text=str(text), modules=modules, level_max=level_max,
                                  actor=actor, run_id=run_id)
        async with contextlib.aclosing(gen):     # closing us must close (and cancel) the run
            async for ev in gen:
                yield ev

    async def pivot(self, entity_id: str, *, modules: list[str] | None = None,
                    level_max: str = "passive", actor: str = "cli",
                    allow_local_files: bool = False) -> AsyncIterator[RunEvent]:
        d = self.store.get_entity(entity_id)
        if d is None:
            raise LookupError(f"no entity {entity_id!r}")
        attrs = dict(d["attrs"])
        if not allow_local_files:
            attrs.pop("path", None)     # AI callers never make modules read local files
        ent = Entity(type=d["type"], value=d["value"], attrs=attrs, sources=d["sources"],
                     tags=d["tags"], first_seen=d["first_seen"], last_seen=d["last_seen"], trust=d["trust"])
        gen = self._runtime().run(ent, input_text=entity_id, modules=modules, level_max=level_max,
                                  actor=actor, seed=False)
        async with contextlib.aclosing(gen):
            async for ev in gen:
                yield ev

    # ----------------------------------------------------------------- outputs
    def report(self, fmt: str = "html", *, out: Path | None = None) -> Path:
        from .report import write_report
        path = write_report(self, fmt, out)
        self.store.audit_append("system", "report.generate", {"format": fmt, "path": str(path)})
        return path

    def export(self, out: Path) -> Path:
        from .export import export_case
        path = export_case(self, out)
        self.store.audit_append("system", "case.export", {"path": str(path)})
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
