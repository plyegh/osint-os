"""Offline test helpers for module authors (⑥ ⑦ ⑧).

    from osint_os.core.testing import FakeContext, collect
    ctx = FakeContext(MyModule, entity=Entity("domain", "example.com"),
                      http={"https://api.example.org/x?q=example.com":
                            (200, {"content-type": "application/json"}, b"{}")},
                      dns={("example.com", "A"): ["93.184.215.14"]})
    findings = await collect(MyModule(), ctx, ctx.entity)
    assert ctx.http.calls[0].url == "https://api.example.org/x?q=example.com"

The fake HTTP client enforces the same egress policy as the real one (Module.hosts, target
host only for level >= direct, SSRF guard on IP literals / local names, ports); it never
touches the network. Fixture keys are the full URL (query params included) or
``"POST <url>"`` for POST requests. Values are ``(status, headers, body)`` or a callable
``(FakeRequest) -> (status, headers, body)``.
"""
from __future__ import annotations

import hashlib
import time
from collections.abc import AsyncIterator, Callable, Mapping
from dataclasses import dataclass
from typing import Any

import httpx

from .egress import EgressPolicy
from .entities import Entity, Evidence, Finding, Level
from .module import BinResult, EgressDenied, HttpResponse, Module, ModuleError
from .scope import in_scope
from .secrets_store import secret_allowed

Fixture = tuple[int, Mapping[str, str], bytes]


@dataclass(slots=True)
class FakeRequest:
    method: str
    url: str
    headers: dict[str, str]
    data: Any = None
    json: Any = None


class FakeHttp:
    def __init__(self, fixtures: Mapping[str, Fixture | Callable[[FakeRequest], Fixture]] | None,
                 policy: EgressPolicy, *, max_redirects: int = 5) -> None:
        self.fixtures = dict(fixtures or {})
        self.policy = policy
        self.max_redirects = max_redirects
        self.calls: list[FakeRequest] = []

    async def get(self, url: str, *, params: Mapping[str, str] | None = None,
                  headers: Mapping[str, str] | None = None, max_bytes: int = 10_000_000,
                  timeout: float = 30.0) -> HttpResponse:
        return self._do("GET", url, params, headers, None, None, max_bytes)

    async def post(self, url: str, *, data: Any = None, json: Any = None,
                   headers: Mapping[str, str] | None = None, max_bytes: int = 10_000_000,
                   timeout: float = 30.0) -> HttpResponse:
        return self._do("POST", url, None, headers, data, json, max_bytes)

    def _lookup(self, method: str, u: httpx.URL) -> Fixture | Callable[[FakeRequest], Fixture]:
        keys = [f"{method} {u}", str(u)] if method != "GET" else [str(u), f"GET {u}"]
        for k in keys:
            if k in self.fixtures:
                return self.fixtures[k]
        raise ModuleError(f"FakeHttp: no fixture for {method} {u}")

    def _do(self, method: str, url: str, params: Mapping[str, str] | None,
            headers: Mapping[str, str] | None, data: Any, json: Any, max_bytes: int) -> HttpResponse:
        u = self.policy.check_url(url)
        if params:
            u = u.copy_merge_params(dict(params))
        for _ in range(self.max_redirects + 1):
            u = self.policy.check_url(u)
            req = FakeRequest(method, str(u), dict(headers or {}), data, json)
            self.calls.append(req)
            fx = self._lookup(method, u)
            status, hdrs, body = fx(req) if callable(fx) else fx
            lower = {k.lower(): v for k, v in hdrs.items()}
            if status in (301, 302, 303, 307, 308) and "location" in lower:
                u = u.join(lower["location"])
                if status == 303 or (status in (301, 302) and method == "POST"):
                    method, data, json = "GET", None, None
                continue
            truncated = len(body) > max_bytes
            return HttpResponse(status=status, url=str(u), headers=lower,
                                content=bytes(body[:max_bytes]), truncated=truncated)
        raise EgressDenied(f"{self.policy.module}: too many redirects")


class FakeDns:
    def __init__(self, answers: Mapping[tuple[str, str], list[str]] | None = None) -> None:
        self.answers = {(n.lower().rstrip("."), t.upper()): list(v) for (n, t), v in (answers or {}).items()}
        self.calls: list[tuple[str, str]] = []

    async def resolve(self, name: str, rdtype: str) -> list[str]:
        key = (name.lower().rstrip("."), rdtype.upper())
        self.calls.append(key)
        return list(self.answers.get(key, []))


class FakeContext:
    """In-memory Context. Evidence goes to ``self.evidence`` (sha256 -> bytes), logs to
    ``self.logs``. ``bins`` maps binary name -> BinResult or callable(argv, stdin) -> BinResult."""

    def __init__(self, module: type[Module] | Module, *, entity: Entity | None = None,
                 http: Mapping[str, Any] | None = None,
                 dns: Mapping[tuple[str, str], list[str]] | None = None,
                 secrets: Mapping[str, str] | None = None, settings: Mapping[str, Any] | None = None,
                 scope: list[str] | None = None, level_max: Level = "passive",
                 bins: Mapping[str, BinResult | Callable[[list[str], bytes | None], BinResult]] | None = None,
                 case_id: str = "test-case") -> None:
        cls = module if isinstance(module, type) else type(module)
        self._cls = cls
        self.case_id = case_id
        self.module = cls.name
        self.level_max = level_max
        self.entity = entity
        self.settings: Mapping[str, Any] = dict(settings or {})
        self.http = FakeHttp(http, EgressPolicy.for_module(cls, entity))
        self.dns = FakeDns(dns)
        self.scope = list(scope or [])
        self._secrets = dict(secrets or {})
        self._bins = dict(bins or {})
        self.evidence: dict[str, bytes] = {}
        self.evidence_meta: list[Evidence] = []
        self.logs: list[tuple[str, str]] = []
        self.bin_calls: list[list[str]] = []

    def secret(self, name: str) -> str | None:
        if not secret_allowed(self._cls, name):
            raise PermissionError(f"{self.module}: secret {name!r} is neither declared in "
                                  "requires_secrets nor a known source key")
        return self._secrets.get(name)

    async def save_evidence(self, data: bytes, *, url: str = "", content_type: str = "",
                            entity_ids: list[str] | None = None, note: str = "") -> Evidence:
        sha = hashlib.sha256(data).hexdigest()
        self.evidence.setdefault(sha, bytes(data))
        ev = Evidence(sha256=sha, module=self.module, url=url,
                      content_type=content_type or "application/octet-stream", size=len(data),
                      retrieved_at=time.time(), entity_ids=list(entity_ids or []), note=note)
        self.evidence_meta.append(ev)
        return ev

    async def run_bin(self, argv: list[str], *, timeout: float = 300.0, stdin: bytes | None = None,
                      network: bool = True, workdir_files: Mapping[str, bytes] | None = None) -> BinResult:
        if not argv or argv[0] not in self._cls.requires_bins:
            raise PermissionError(f"binary {argv[0] if argv else ''!r} is not declared in requires_bins")
        self.bin_calls.append(list(argv))
        res = self._bins.get(argv[0])
        if res is None:
            raise FileNotFoundError(f"FakeContext: no fake result for binary {argv[0]!r}")
        return res(list(argv), stdin) if callable(res) else res

    def in_scope(self, entity: Entity) -> bool:
        return in_scope(entity, self.scope)

    def log(self, level: str, message: str) -> None:
        self.logs.append((level, message))


async def collect(module: Module, ctx: Any, entity: Entity) -> list[Finding]:
    """Run a module to completion and return everything it yielded."""
    agen: AsyncIterator[Finding] = module.run(ctx, entity)
    return [f async for f in agen]
