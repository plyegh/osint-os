"""The real Context handed to modules by the runtime (implements module.Context)."""
from __future__ import annotations

import dataclasses
import logging
import time
from collections.abc import Callable, Mapping
from typing import Any

from .entities import Entity, Evidence, Level
from .errors import SandboxUnavailable
from .evidence import EvidenceFiles
from .module import BinResult, DnsResolver, EgressDenied, HttpClient, Module, ModuleError
from .sandbox import SandboxLimits, find_binary, run_sandboxed, tor_argv
from .scope import in_scope
from .secrets_store import lookup_secret, secret_allowed
from .store import Store

log = logging.getLogger("osint_os.modules")

Sink = Callable[[str, str, dict[str, Any]], None]   # (kind, module, data)
_LOG_LEVELS = {"debug", "info", "warning", "error"}


class RunContext:
    def __init__(self, *, case_id: str, module: type[Module], level_max: Level,
                 settings: Mapping[str, Any], http: HttpClient, dns: DnsResolver, store: Store,
                 files: EvidenceFiles, scope: list[str], sink: Sink,
                 sandbox_limits: SandboxLimits,
                 secret_lookup: Callable[[str], str | None] = lookup_secret) -> None:
        self.case_id = case_id
        self.module = module.name
        self.level_max = level_max
        self.settings = settings
        self.http = http
        self.dns = dns
        self._cls = module
        self._store = store
        self._files = files
        self._scope = list(scope)
        self._sink = sink
        self._limits = sandbox_limits
        self._secret_lookup = secret_lookup
        self._ran_bin = False

    def secret(self, name: str) -> str | None:
        if not secret_allowed(self._cls, name):
            raise PermissionError(f"{self.module}: secret {name!r} is neither declared in "
                                  "requires_secrets nor a known source key")
        return self._secret_lookup(name)

    async def save_evidence(self, data: bytes, *, url: str = "", content_type: str = "",
                            entity_ids: list[str] | None = None, note: str = "") -> Evidence:
        sha, size = self._files.put(data)
        ev = Evidence(sha256=sha, module=self.module, url=str(url)[:4096],
                      content_type=(content_type or "application/octet-stream")[:200], size=size,
                      retrieved_at=time.time(), entity_ids=list(entity_ids or []), note=str(note)[:4096])
        await self._store.write(self._store.add_evidence, ev)
        self._sink("evidence", self.module, ev.to_dict())
        return ev

    async def run_bin(self, argv: list[str], *, timeout: float = 300.0, stdin: bytes | None = None,
                      network: bool = True, workdir_files: Mapping[str, bytes] | None = None) -> BinResult:
        self._sink("log", self.module, {"level": "info", "message": f"run_bin {argv[0] if argv else ''}"})
        net = self.settings.get("net", {}) if isinstance(self.settings, Mapping) else {}
        net = net if isinstance(net, Mapping) else {}
        limits = self._limits
        if net.get("mode") == "tor" and not limits.tor:
            limits = dataclasses.replace(limits, tor=True, tor_strict=bool(net.get("strict")))
        if network and limits.tor and argv:
            # External tools resolve and connect on their own and would bypass Tor: only tools
            # with a native proxy flag run in Tor mode (flag injected); tor-strict is enforced
            # by the firewall. Everything else fails closed.
            try:
                argv = tor_argv(list(argv), limits)
            except PermissionError as e:
                raise EgressDenied(f"{self.module}: {e}") from e
        try:
            res = await run_sandboxed(argv, allowed_bins=tuple(self._cls.requires_bins),
                                      timeout=min(timeout, self._cls.timeout), stdin=stdin,
                                      network=network, workdir_files=workdir_files, limits=limits)
        except SandboxUnavailable as e:
            raise ModuleError(str(e), code="not_installed") from e
        except FileNotFoundError as e:
            if find_binary(argv[0]) is not None:
                raise
            raise ModuleError(f"{argv[0]} is not installed", code="not_installed") from e
        self._ran_bin = self._ran_bin or network
        return res

    def lookup_failure(self) -> ModuleError | None:
        """The last connection error if this module asked something and nothing at all answered."""
        failures = [getattr(c, "failure", None) for c in (self.dns, self.http)]
        answered = self._ran_bin or any(getattr(c, "answered", 0) for c in (self.dns, self.http))
        return None if answered else next((f for f in failures if f is not None), None)

    def in_scope(self, entity: Entity) -> bool:
        return in_scope(entity, self._scope)

    def log(self, level: str, message: str) -> None:
        level = level if level in _LOG_LEVELS else "info"
        msg = str(message)[:4000]
        log.log(logging.getLevelName(level.upper()), "%s: %s", self.module, msg)
        self._sink("log", self.module, {"level": level, "message": msg})
