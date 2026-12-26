"""Source check (contract S1): one harmless question per source, never a target."""
from __future__ import annotations

import ast
import asyncio
import json
import re
import socket
import stat
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest

import osint_os
from osint_os import cli
from osint_os.config import load_config, user_state_dir
from osint_os.core import detect, net, ratelimit, sources
from osint_os.core.entities import Entity, Finding, LogEvent, Relation
from osint_os.core.module import Context, EgressDenied, Module, ModuleError
from osint_os.modules import REGISTRY

from .test_net import PUBLIC, Body, FakeStream

KEY = "SECRETKEY/123"


def module(name: str, work, **attrs) -> type[Module]:
    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        async for f in work(ctx, entity):
            yield f
    base = {"name": name, "title": name, "title_ko": "가", "description": "d", "category": "infra",
            "input_types": frozenset({"domain"}), "output_types": frozenset({"ip"}),
            "hosts": ("api.example.org",), "probe": ("domain", "example.com"), "rate_per_host": 1000.0,
            "run": run}
    return type("M", (Module,), {**base, **attrs})


async def ask(ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
    r = await ctx.http.get("https://api.example.org/x", params={"q": entity.value})
    if r.status != 200:
        raise ModuleError("rate limited" if r.status == 429 else f"unexpected HTTP status {r.status}",
                          code="rate_limited" if r.status == 429 else "error")
    yield await ctx.save_evidence(r.content)
    try:
        answer = r.json()
    except ValueError as e:
        raise ModuleError("response is not valid JSON") from e
    if answer:
        ip = Entity("ip", answer["ip"])
        yield ip
        yield Relation(entity.id, ip.id, "resolves_to")
        raise AssertionError("asked for more than was needed")
    yield LogEvent("info", "nothing", "no_result")


@pytest.fixture(autouse=True)
def public_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)

    async def gai(self, host, port, *a, **kw):
        ip = "10.0.0.7" if host == "private.example.org" else PUBLIC[0]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]
    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", gai)


def web(body: bytes = b"{}", status: int = 200, headers: dict | None = None, seen: list | None = None):
    def handler(req: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(req)
        return httpx.Response(status, headers=headers or {}, stream=Body(body),
                              extensions={"network_stream": FakeStream(PUBLIC)})
    return httpx.MockTransport(handler)


async def rows(cfg, *mods: type[Module], names=None, transport=None, secret=lambda n: None) -> list[dict]:
    got = [e async for e in sources.check(names, actor="gui", registry={m.name: m for m in mods}, config=cfg,
                                          transport=transport or web(), secret_lookup=secret)]
    assert [e.kind for e in got] == ["sources_started", *["source_checked"] * (len(got) - 2),
                                     "sources_finished"]
    return [e.data for e in got[1:-1]]


@pytest.mark.parametrize(("answer", "state", "code"), [
    ({"body": b'{"ip": "93.184.215.14"}'}, "works", ""),
    ({"body": b"{}"}, "changed", "no_result"),
    ({"body": b"<html>"}, "changed", "changed_form"),
    ({"body": b'{"address": 1}'}, "changed", "changed_form"),          # KeyError in the module
    ({"status": 404}, "changed", "changed_form"),
    ({"status": 429, "headers": {"retry-after": "99"}}, "limited", "rate_limited"),
    ({"status": 403}, "limited", "refused"),
    ({"status": 502}, "unreachable", "server_error"),
    ({"status": 302, "headers": {"location": "https://elsewhere.publicinterest.org/"}}, "changed", "moved"),
])
async def test_what_an_answer_means(cfg, answer, state, code) -> None:
    seen: list = []
    [row] = await rows(cfg, module("test.a", ask), transport=web(seen=seen, **answer))
    assert (row["state"], row["code"]) == (state, code)
    assert len(seen) == 1 and str(seen[0].url) == "https://api.example.org/x?q=example.com"
    assert row["name"] == "test.a" and row["title_ko"] == "가" and row["ms"] >= 0
    assert (row["detail"] == "") == (state == "works")


@pytest.mark.parametrize(("error", "code"), [
    (httpx.ConnectError("refused"), "offline"), (httpx.ReadTimeout("slow"), "timeout"),
    (httpx.ConnectError("certificate verify failed"), "offline")])
async def test_no_connection(cfg, error, code) -> None:
    def handler(req):
        raise error
    [row] = await rows(cfg, module("test.a", ask), transport=httpx.MockTransport(handler))
    assert (row["state"], row["code"]) == ("unreachable", code)


async def test_a_failure_the_module_swallows_and_a_name_in_a_private_network(cfg) -> None:
    async def quiet(ctx, entity):
        try:
            await ctx.http.get("https://private.example.org/")
        except (ModuleError, EgressDenied):
            return
        yield entity

    async def loud(ctx, entity):
        await ctx.http.get("https://private.example.org/")
        yield entity

    def down(req):
        raise httpx.ConnectError("x")
    a, b = await rows(cfg, module("test.a", loud, hosts=("private.example.org",)),
                      module("test.b", quiet, hosts=("private.example.org",)),
                      transport=httpx.MockTransport(down))
    assert (a["state"], a["code"]) == ("unreachable", "offline")
    assert b["state"] != "works"


async def test_time_limit(cfg) -> None:
    async def slow(ctx, entity):
        await asyncio.sleep(5)
        yield entity
    [row] = await rows(cfg, module("test.a", slow, timeout=0.05))
    assert row["code"] == "timeout"


async def test_facts_about_the_input_count_only_when_the_module_gives_nothing_else(cfg, monkeypatch) -> None:
    async def facts(ctx, entity):
        await ctx.http.get("https://api.example.org/x")
        yield Entity(entity.type, entity.value, attrs={"evidence": "x"})
    monkeypatch.setattr(sources, "_FACTS_ONLY", frozenset({"test.a"}))
    own, other = await rows(cfg, module("test.a", facts), module("test.b", facts))
    assert own["state"] == "works" and other["code"] == "no_result"


async def test_a_target_is_never_contacted(cfg) -> None:
    async def never(ctx, entity):
        raise AssertionError("started")
        yield entity
    mods = [module("test.a", never, level="direct"), module("test.b", never, level="active"),
            module("test.c", never, resolves_target=True), module("test.d", never, requires_bins=("sh",)),
            module("test.e", never, probe=None),
            module("test.f", never, requires_secrets=("shodan_api_key",)),
            module("test.g", never, level="direct", requires_secrets=("shodan_api_key",))]
    seen: list = []
    got = await rows(cfg, *mods, transport=web(seen=seen), names=[m.name for m in mods])
    assert [r["code"] for r in got] == ["touches_target", "touches_target", "asks_target_dns", "large_tool",
                                        "no_question", "needs_key", "touches_target"]
    assert not seen


async def test_no_program_and_no_dns_in_tor(cfg) -> None:
    import dataclasses

    async def tool(ctx, entity):
        await ctx.run_bin(["sh"])
        yield Entity("ip", "1.1.1.1")

    async def dns(ctx, entity):
        raise AssertionError("started")
        yield entity
    [row] = await rows(cfg, module("test.a", tool))
    assert row["state"] == "changed"
    [row] = await rows(dataclasses.replace(cfg, net_mode="tor"), module("infra.asn", dns, hosts=()))
    assert (row["state"], row["code"]) == ("skipped", "no_dns_in_tor")


async def test_no_key_in_any_result(cfg) -> None:
    async def leaky(ctx, entity):
        key = ctx.secret("shodan_api_key")
        await ctx.http.get("https://api.example.org/x", params={"key": key})
        raise ModuleError(f"bad ?key={key} or SECRETKEY%2F123\u202e\x1b[31m")
        yield entity
    m = module("test.a", leaky, requires_secrets=("shodan_api_key",))
    [row] = await rows(cfg, m, secret=lambda n: KEY)
    text = json.dumps(row) + (user_state_dir() / "sources.json").read_text()
    assert row["state"] == "changed" and "SECRETKEY" not in text and "***" in row["detail"]
    assert "\\u202e" not in json.dumps(row) and "\\u001b" not in json.dumps(row)


async def test_only_a_person_and_only_once(cfg) -> None:
    reg = {"test.a": module("test.a", ask)}
    for actor in ("mcp:claude", "ai:openai", "system", ""):
        with pytest.raises(PermissionError):
            await anext(sources.check(actor=actor, registry=reg, config=cfg))
    with pytest.raises(LookupError):
        await anext(sources.check(["nope"], actor="cli", registry=reg, config=cfg))
    first = sources.check(actor="cli", registry=reg, config=cfg, transport=web())
    await anext(first)
    with pytest.raises(sources.CheckRunning):
        await anext(sources.check(actor="gui", registry=reg, config=cfg, transport=web()))
    await first.aclose()                    # stopped: the next one can start
    assert len(await rows(cfg, *reg.values())) == 1


def test_the_ai_gateway_does_not_know_it() -> None:
    for p in (Path(osint_os.__file__).parent / "ai").rglob("*.py"):
        for node in ast.walk(ast.parse(p.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom):
                names = {(node.module or "").rpartition(".")[2], *(a.name for a in node.names)}
                assert "sources" not in names, p


async def test_the_last_results_are_private_and_checked_when_read(cfg) -> None:
    a, b = module("test.a", ask), module("test.b", ask)
    reg = {"test.b": b, "test.a": a, "test.local": module("test.local", ask, hosts=())}
    empty = sources.last(reg)
    assert empty["checked_at"] is None
    assert [(r["name"], r["state"]) for r in empty["sources"]] == [("test.a", None), ("test.b", None)]
    await rows(cfg, a, b, names=["test.b"], transport=web(b'{"ip": "1.1.1.1"}'))
    path = user_state_dir() / "sources.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 and stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    now = sources.last(reg)
    assert [r["state"] for r in now["sources"]] == [None, "works"] and now["checked_at"] > 0
    await rows(cfg, a, b, names=["test.a"])                 # the other result stays
    assert [r["state"] for r in sources.last(reg)["sources"]] == ["changed", "works"]
    good = json.loads(path.read_text())["sources"]["test.b"]
    for bad in ("{", "[]", '{"sources": 3}', json.dumps({"sources": {"test.b": {**good, "code": "x"}}}),
                json.dumps({"sources": {"test.b": {**good, "ms": "1"}}}), "[" * 100_000,
                *(json.dumps({"sources": {"test.b": {**good, k: v}}}) for k, v in (
                    ("at", float("nan")), ("at", float("inf")), ("at", 1e300), ("at", True), ("at", None),
                    ("at", -1), ("ms", float("nan")), ("ms", 10**30), ("ms", []), ("code", ["x"]),
                    ("code", {}), ("detail", 3), ("detail", None))),
                '{"sources": {"test.b": []}}', '{"sources": []}', "null", "\udc80"):
        path.write_text(bad, encoding="utf-8", errors="surrogateescape")
        assert sources.last(reg)["checked_at"] is None, bad[:200]
        json.dumps(sources.last(reg), allow_nan=False)      # what the API answers
    path.unlink()
    path.symlink_to("/etc/passwd")
    assert sources.last(reg)["checked_at"] is None


def test_state_directory(monkeypatch, tmp_path) -> None:
    assert user_state_dir() == Path.home() / ".local/state/osint-os"
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    assert user_state_dir() == tmp_path / "osint-os"
    monkeypatch.setenv("XDG_STATE_HOME", "relative")
    assert user_state_dir() == Path.home() / ".local/state/osint-os"


# --------------------------------------------------------------------------- the real modules
def test_the_questions_are_public_things() -> None:
    known = sources.sources()
    assert "infra.asn" in known and "media.exif" not in known and "infra.org_registry_links" not in known
    asked = {n: m for n, m in REGISTRY.items() if m.probe is not None}
    assert len(asked) >= 19
    for name, m in asked.items():
        assert name in known and m.level == "passive" and not m.resolves_target and not m.requires_bins, name
        type_, value = m.probe
        assert type_ in m.input_types, name
        ent = Entity(type_, value)
        assert type_ not in ("email", "phone", "person"), f"{name}: no question about a person"
        assert not detect.sensitive_kind(ent.value)
        if type_ == "domain":
            assert value in ("example.com", "iana.org"), name
    # every other source says why it is not asked
    cfg = load_config([])
    for name, m in known.items():
        assert name in asked or sources._skip(m, cfg, lambda n: "k") in (
            "touches_target", "asks_target_dns", "large_tool", "no_question"), name


async def test_real_modules_understand_a_changed_answer(cfg, monkeypatch) -> None:
    """Whatever a source sends instead of its usual answer, it is never called ``works``."""
    async def resolve(self, name, rdtype):
        self.answered += 1
        return ["not | what | it | was"]
    monkeypatch.setattr(net.PolicyDnsResolver, "resolve", resolve)

    async def at_once(self, host, rate):
        return None
    monkeypatch.setattr(ratelimit.HostRateLimiter, "acquire", at_once)
    asked = [m for m in REGISTRY.values() if m.probe is not None]
    for body in (b"<html>We have moved</html>", b"[]", b"{}", b'{"new": {"form": 1}}', b""):
        for row in await rows(cfg, *asked, transport=web(body), secret=lambda n: "k" * 32):
            assert row["state"] in ("changed", "unreachable"), (row, body)
            assert "k" * 32 not in row["detail"]


def test_cli(monkeypatch, capsys, cfg) -> None:
    real = sources.check
    reg = {"test.a": module("test.a", ask), "test.b": module("test.b", ask, probe=None)}
    monkeypatch.setattr(sources, "check", lambda names, actor: real(
        names, actor=actor, registry=reg, config=cfg, transport=web()))
    assert cli.main(["sources", "check"]) == cli.EXIT_PARTIAL
    text = capsys.readouterr().out
    assert re.search(r"^changed +test\.a +it answered", text, re.M) and "1 changed, 1 skipped" in text
    assert cli.main(["sources", "check", "test.b", "--json"]) == cli.EXIT_OK
    [line] = capsys.readouterr().out.splitlines()
    assert json.loads(line)["state"] == "skipped"
    assert cli.main(["sources", "check", "test.z"]) == cli.EXIT_NOT_FOUND


async def test_real_modules_read_a_usual_answer(cfg) -> None:
    """The questions of the modules whose only product is facts about the input."""
    asked = REGISTRY["person.btc_explorer"]
    stats = {"tx_count": 5, "funded_txo_sum": 100, "spent_txo_sum": 0}
    body = {"address": asked.probe[1], "chain_stats": stats, "mempool_stats": stats}
    [row] = await rows(cfg, asked, transport=web(json.dumps(body).encode()))
    assert row["state"] == "works"
    asked = REGISTRY["infra.tor_relay"]
    relay = {"fingerprint": "F2044413DAC2E02E3D6BCF4735A19BCA1DE97281", "nickname": "gabelmoo",
             "or_addresses": [f"{asked.probe[1]}:443"], "flags": ["Authority"]}
    for relays, state in (([relay], "works"), ([], "changed")):
        body = {"relays_published": "2026-12-25 00:00:00", "relays": relays}
        [row] = await rows(cfg, asked, transport=web(json.dumps(body).encode()))
        assert row["state"] == state
