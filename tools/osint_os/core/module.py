"""Module API — BINDING CONTRACT (owner: ① architect). See docs/contracts/module-api.md.

A module turns one input entity into a stream of Findings. Modules never touch the network,
the filesystem or subprocesses directly: they only use the Context they are given, which
enforces egress policy, rate limits, size limits, sandboxing and audit logging.
"""
from __future__ import annotations

import abc
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, ClassVar, Mapping, Protocol, runtime_checkable

from .entities import Entity, Evidence, Finding, Level

ERROR_CODES = frozenset({"error", "offline", "blocked", "rate_limited", "timeout", "needs_key",
                         "not_installed", "bad_input"})


class ModuleError(RuntimeError):
    """Expected, user-facing failure of a module (bad response, missing key, ...)."""

    def __init__(self, message: object = "", *, code: str = "error") -> None:
        super().__init__(message)
        if code not in ERROR_CODES:
            raise ValueError(f"unknown error code {code!r}")
        self.code = code


class EgressDenied(PermissionError):
    """Raised by Context.http when a request violates the egress policy
    (host not declared by the module, private/loopback address, level too high, ...)."""


@dataclass(slots=True)
class HttpResponse:
    status: int
    url: str                    # final URL after (policy-checked) redirects
    headers: Mapping[str, str]
    content: bytes              # truncated to max_bytes; see .truncated
    truncated: bool = False

    def text(self, encoding: str | None = None) -> str:
        return self.content.decode(encoding or "utf-8", errors="replace")

    def json(self) -> Any:
        import json
        return json.loads(self.content)


@dataclass(slots=True)
class BinResult:
    returncode: int
    stdout: bytes
    stderr: bytes
    timed_out: bool = False


@runtime_checkable
class HttpClient(Protocol):
    async def get(self, url: str, *, params: Mapping[str, str] | None = None,
                  headers: Mapping[str, str] | None = None, max_bytes: int = 10_000_000,
                  timeout: float = 30.0) -> HttpResponse: ...

    async def post(self, url: str, *, data: Any = None, json: Any = None,
                   headers: Mapping[str, str] | None = None, max_bytes: int = 10_000_000,
                   timeout: float = 30.0) -> HttpResponse: ...


@runtime_checkable
class DnsResolver(Protocol):
    async def resolve(self, name: str, rdtype: str) -> list[str]:
        """Return textual RDATA. Empty list for NXDOMAIN/NoAnswer only; raises
        ``ModuleError(code="offline")`` when no answer could be had."""
        ...


@runtime_checkable
class Context(Protocol):
    case_id: str
    module: str                      # name of the running module
    level_max: Level                 # highest level allowed for this run
    settings: Mapping[str, Any]      # merged /etc/osint-os/osint.toml + user config + case settings
    http: HttpClient
    dns: DnsResolver

    def secret(self, name: str) -> str | None:
        """API key from the OS keyring (libsecret). Never logged, never stored in the case."""
        ...

    async def save_evidence(self, data: bytes, *, url: str = "", content_type: str = "",
                            entity_ids: list[str] | None = None, note: str = "") -> Evidence:
        """Store bytes content-addressed in the case evidence store (sha256, mode 0600)."""
        ...

    async def run_bin(self, argv: list[str], *, timeout: float = 300.0, stdin: bytes | None = None,
                      network: bool = True, workdir_files: Mapping[str, bytes] | None = None) -> BinResult:
        """Run an external tool WITHOUT a shell inside a bubblewrap sandbox (read-only /usr,
        private /tmp, no home access, optional network). argv[0] must be declared in
        Module.requires_bins. Callers must put '--' before user-controlled values where the
        tool supports it, and must never build argv from untrusted strings that start with '-'."""
        ...

    def in_scope(self, entity: Entity) -> bool:
        """True if the entity is inside the case's authorised scope (needed for level 'active')."""
        ...

    def log(self, level: str, message: str) -> None: ...


class Module(abc.ABC):
    """Base class. Subclasses are registered in osint_os.modules.REGISTRY."""

    name: ClassVar[str]                       # "infra.dns" — <category>.<short>
    title: ClassVar[str]
    description: ClassVar[str]
    title_ko: ClassVar[str] = ""              # optional Korean texts for the GUI
    description_ko: ClassVar[str] = ""
    category: ClassVar[str]                   # "infra" | "person" | "media"
    input_types: ClassVar[frozenset[str]]
    output_types: ClassVar[frozenset[str]] = frozenset()
    level: ClassVar[Level] = "passive"
    hosts: ClassVar[tuple[str, ...]] = ()     # third-party hosts contacted (egress allowlist)
    requires_bins: ClassVar[tuple[str, ...]] = ()
    requires_secrets: ClassVar[tuple[str, ...]] = ()  # keyring names, e.g. "shodan_api_key"
    timeout: ClassVar[float] = 120.0
    rate_per_host: ClassVar[float] = 1.0      # max requests/second per host (default polite)
    resolves_target: ClassVar[bool] = False   # sends DNS queries for the input name
    # For watches (core/watch.py). Attributes that differ at every request or say nothing about the
    # target, as dotted paths ("rdap.status"; lists are looked into); "*" = every attribute.
    volatile_attrs: ClassVar[tuple[str, ...]] = ()
    # True: a record of what was seen in the past, or only a part of a longer list. Something that is
    # missing from a later answer is not gone, so a watch reports what is new, never ``removed``.
    history: ClassVar[bool] = False
    # Entity types of which the source shows only some at a time (address pools of DNS): one that is missing
    # counts as removed only after it was missing in two checks in a row.
    rotating: ClassVar[frozenset[str]] = frozenset()
    catalog_refs: ClassVar[tuple[str, ...]] = ()  # cipher387 catalog ids this module wraps
    # For ``osint sources check``: (entity type, value) of a harmless question about a public thing that the
    # source is known to answer. None: the module is skipped, with the reason shown.
    probe: ClassVar[tuple[str, str] | None] = None

    @abc.abstractmethod
    def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        """Async generator yielding Entity / Relation / Evidence / LogEvent objects."""
        raise NotImplementedError

    @classmethod
    def info(cls) -> dict[str, Any]:
        return {
            "name": cls.name, "title": cls.title, "description": cls.description,
            "title_ko": cls.title_ko, "description_ko": cls.description_ko,
            "category": cls.category, "input_types": sorted(cls.input_types),
            "output_types": sorted(cls.output_types), "level": cls.level,
            "hosts": list(cls.hosts), "requires_bins": list(cls.requires_bins),
            "requires_secrets": list(cls.requires_secrets), "catalog_refs": list(cls.catalog_refs),
            "resolves_target": cls.resolves_target,
        }


@dataclass(slots=True)
class RunEvent:
    """Event streamed by Case.run()/pivot() to CLI, GUI (SSE) and MCP."""
    kind: str            # started | entity | relation | evidence | log | module_started |
                         # module_finished | module_error | approval_required | finished
    run_id: str
    module: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    ts: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "run_id": self.run_id, "module": self.module,
                "data": self.data, "ts": self.ts}
