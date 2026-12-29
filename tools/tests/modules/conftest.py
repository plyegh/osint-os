"""Minimal offline fake of the Context protocol (core/module.py) for module tests.

Replace with ``osint_os.core.testing.FakeContext`` once ⑤ ships it. Behaviour mirrors the
documented runtime guarantees that matter for modules:
* http: URL(+params) -> fixture map; refuses hosts not declared in ``module.hosts`` (plus the
  target host for ``direct`` modules), also for the final URL after a redirect; enforces max_bytes.
* dns: (name, rdtype) -> list[str]; unknown -> [] (NXDOMAIN/NoAnswer). ``dns.offline = True`` or
  ``dns.fail(name, rdtype)`` raise ModuleError(offline), as the engine does when nobody answers.
* run_bin: argv[0] must be in ``module.requires_bins``; returns canned BinResult.
* save_evidence: sha256 content addressing; an empty file is a bug in the module.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

import pytest

from osint_os.core.egress import EgressPolicy
from osint_os.core.entities import Entity, Evidence, LogEvent, Relation
from osint_os.core.module import BinResult, EgressDenied, HttpResponse, Module, ModuleError

FIXTURES = Path(__file__).parent / "fixtures"


def fixture_bytes(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def _key(url: str, params: Mapping[str, str] | None = None) -> str:
    p = urlsplit(url)
    items = parse_qsl(p.query, keep_blank_values=True) + list((params or {}).items())
    q = urlencode(sorted(items))
    return f"{p.scheme}://{p.netloc.lower()}{p.path or '/'}" + (f"?{q}" if q else "")


@dataclass
class Route:
    status: int = 200
    body: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)
    final_url: str | None = None  # simulate a (policy-checked) redirect


def resp(
    body: Any = b"", status: int = 200, headers: Mapping[str, str] | None = None, final_url: str | None = None
) -> Route:
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
    elif isinstance(body, str):
        body = body.encode()
    return Route(status=status, body=body, headers=dict(headers or {}), final_url=final_url)


class FakeHttp:
    def __init__(self, ctx: FakeContext):
        self.ctx = ctx
        self.routes: dict[str, Route | Callable[..., Route] | Exception] = {}
        self.calls: list[tuple[str, str, Any]] = []

    def add(
        self,
        url: str,
        route: Route | Callable[..., Route] | Exception,
        params: Mapping[str, str] | None = None,
    ) -> None:
        self.routes[_key(url, params)] = route

    def _allowed(self, host: str) -> bool:
        mod = self.ctx.module_cls
        target = self.ctx.target_host if mod and mod.level != "passive" else None
        return EgressPolicy("test", frozenset(mod.hosts if mod else ()), target=target).host_allowed(host)

    async def _do(self, method: str, url: str, params: Any, max_bytes: int, payload: Any) -> HttpResponse:
        host = (urlsplit(url).hostname or "").lower()
        if not self._allowed(host):
            raise EgressDenied(f"host {host} not declared")
        key = _key(url, params)
        self.calls.append((method, key, payload))
        route = self.routes.get(key)
        if route is None:
            raise AssertionError(f"no fixture for {method} {key}")
        if isinstance(route, Exception):
            raise route
        if callable(route):
            route = route(url=url, params=params, payload=payload)
        final = route.final_url or key
        fhost = (urlsplit(final).hostname or "").lower()
        if not self._allowed(fhost):
            raise EgressDenied(f"test: host {fhost!r} is not declared in Module.hosts")
        body = route.body
        truncated = len(body) > max_bytes
        headers = {k.lower(): v for k, v in route.headers.items()}
        return HttpResponse(
            status=route.status, url=final, headers=headers, content=body[:max_bytes], truncated=truncated
        )

    async def get(self, url, *, params=None, headers=None, max_bytes=10_000_000, timeout=30.0):
        return await self._do("GET", url, params, max_bytes, None)

    async def post(self, url, *, data=None, json=None, headers=None, max_bytes=10_000_000, timeout=30.0):
        return await self._do("POST", url, None, max_bytes, data if data is not None else json)


class FakeDns:
    def __init__(self) -> None:
        self.answers: dict[tuple[str, str], list[str]] = {}
        self.calls: list[tuple[str, str]] = []
        self.offline = False
        self.failing: set[tuple[str, str]] = set()

    def fail(self, name: str, rdtype: str) -> None:
        self.failing.add((name.lower().rstrip("."), rdtype.upper()))

    def add(self, name: str, rdtype: str, answers: list[str]) -> None:
        self.answers[(name.lower().rstrip("."), rdtype.upper())] = answers

    async def resolve(self, name: str, rdtype: str) -> list[str]:
        k = (name.lower().rstrip("."), rdtype.upper())
        self.calls.append(k)
        if self.offline or k in self.failing:
            raise ModuleError("DNS: no answer", code="offline")
        return list(self.answers.get(k, []))


class FakeContext:
    def __init__(
        self,
        module_cls: type[Module] | None = None,
        *,
        level_max: str = "direct",
        settings: Mapping[str, Any] | None = None,
        secrets: Mapping[str, str] | None = None,
        target_host: str | None = None,
        scope: tuple[str, ...] = (),
    ):
        self.case_id = "test-case"
        self.module_cls = module_cls
        self.module = module_cls.name if module_cls else "test"
        self.level_max = level_max
        self.settings = dict(settings or {})
        self._secrets = dict(secrets or {})
        self.target_host = target_host
        self.scope = scope
        self.http = FakeHttp(self)
        self.dns = FakeDns()
        self.bins: dict[str, BinResult | Callable[..., BinResult]] = {}
        self.bin_calls: list[dict[str, Any]] = []
        self.evidence: dict[str, bytes] = {}
        self.logs: list[tuple[str, str]] = []
        self.secret_requests: list[str] = []

    def secret(self, name: str) -> str | None:
        self.secret_requests.append(name)
        return self._secrets.get(name)

    async def save_evidence(
        self,
        data: bytes,
        *,
        url: str = "",
        content_type: str = "",
        entity_ids: list[str] | None = None,
        note: str = "",
    ) -> Evidence:
        assert data, "empty evidence file"
        h = hashlib.sha256(data).hexdigest()
        self.evidence[h] = data
        return Evidence(
            sha256=h,
            module=self.module,
            url=url,
            content_type=content_type or "application/octet-stream",
            size=len(data),
            entity_ids=list(entity_ids or []),
            note=note,
        )

    async def run_bin(self, argv, *, timeout=300.0, stdin=None, network=True, workdir_files=None):
        assert self.module_cls is not None
        assert argv and argv[0] in self.module_cls.requires_bins, f"undeclared binary {argv[:1]}"
        assert all(isinstance(a, str) for a in argv)
        self.bin_calls.append(
            {
                "argv": list(argv),
                "timeout": timeout,
                "stdin": stdin,
                "network": network,
                "workdir_files": dict(workdir_files or {}),
            }
        )
        r = self.bins.get(argv[0])
        if r is None:
            raise AssertionError(f"no canned result for {argv[0]}")
        return r(argv=argv, workdir_files=workdir_files) if callable(r) else r

    def in_scope(self, entity: Entity) -> bool:
        return entity.value in self.scope

    def log(self, level: str, message: str) -> None:
        self.logs.append((level, message))


class Result:
    def __init__(self, findings: list[Any]):
        self.findings = findings
        self.entities = [f for f in findings if isinstance(f, Entity)]
        self.relations = [f for f in findings if isinstance(f, Relation)]
        self.evidence = [f for f in findings if isinstance(f, Evidence)]
        self.logs = [f for f in findings if isinstance(f, LogEvent)]

    def values(self, type_: str) -> set[str]:
        return {e.value for e in self.entities if e.type == type_}

    def get(self, type_: str, value: str) -> Entity:
        matches = [e for e in self.entities if e.type == type_ and e.value == value]
        assert matches, f"{type_}:{value} not emitted; have {sorted(self.values(type_))}"
        merged = Entity(type=type_, value=value)
        for m in matches:
            merged.attrs.update(m.attrs)
        return merged

    def rels(self, kind: str) -> set[tuple[str, str]]:
        return {(r.src, r.dst) for r in self.relations if r.kind == kind}

    def check_integrity(self, input_entity: Entity) -> None:
        """Every relation endpoint is the input entity or an entity emitted *earlier* (streaming)."""
        ids = {input_entity.id}
        for f in self.findings:
            assert isinstance(f, (Entity, Relation, Evidence, LogEvent)), f
            if isinstance(f, Entity):
                ids.add(f.id)
            elif isinstance(f, Relation):
                assert f.src in ids, f"relation from unemitted entity {f.src}"
                assert f.dst in ids, f"relation to unemitted entity {f.dst}"


async def run_module(module_cls: type[Module], ctx: FakeContext, entity: Entity) -> Result:
    findings = [f async for f in module_cls().run(ctx, entity)]
    res = Result(findings)
    res.check_integrity(entity)
    return res


@pytest.fixture
def make_ctx():
    return FakeContext
