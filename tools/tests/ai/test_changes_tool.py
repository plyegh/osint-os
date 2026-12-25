"""E1: an AI reads what repeated checks found. It never adds, runs or removes a watch, by no route."""
from __future__ import annotations

import ast
import json
import os
import shutil
import tempfile
import tomllib
from pathlib import Path

import httpx
import pytest

import osint_os.ai
from osint_os.ai import policy as P
from osint_os.ai import providers
from osint_os.ai import tools as T
from osint_os.ai.chat import ChatSession
from osint_os.ai.client import GatewayClient
from osint_os.ai.gatewayd import GatewayServer
from osint_os.ai.mcp_server import Forwarder, build_server
from osint_os.core.entities import Entity

from .conftest import INJECTION, unwrap
from .test_gatewayd import _raw
from .test_providers import Recorder, anthropic_text, anthropic_tool_turn, collect, ok

DOM = "domain:example.com"
FORBIDDEN = {"add_watch", "remove_watch", "run_watch", "mark_changes_seen", "mark_seen", "run_due",
             "auto_set"}
NAMES = ["watch", "watches", "watch_add", "add_watch", "watch_run", "run_watch", "watch_rm", "remove_watch",
         "watch_auto", "changes_seen", "mark_changes_seen", "changes ", "Changes", "_t_changes", "__class__"]


@pytest.fixture
def watched(make_case, opener):
    """Case c1 with a watch, one missed source and three changes that nobody has seen."""
    make_case("c1", scope=["example.com"])
    with opener("c1") as c:
        c.store.upsert_entity(Entity("domain", "example.com", trust="analyst"))
        w = c.add_watch(DOM, modules=["test.passive"], every="daily", actor="cli")["id"]
        with c.store.tx() as t:
            missed = [{"module": "test.passive", "code": "offline", "message": INJECTION}]
            t.execute("UPDATE watches SET last_run = 5, not_checked_json = ?", (json.dumps(missed),))
            for n in (1, 2, 3):
                t.execute("INSERT INTO changes(watch_id, entity_id, run_id, ts, module, kind, subject, attr,"
                          " old_json, new_json) VALUES (?,?,'r',?,'test.passive','changed',?,'a',?,?)",
                          (w, DOM, 100.0 * n, INJECTION, json.dumps(INJECTION), json.dumps({INJECTION: n})))

    def state() -> tuple:
        with opener("c1") as c:
            tables = ("watches", "watch_modules", "watch_items", "changes")
            return c.watches(), [[tuple(r) for r in c.store._q(f"SELECT * FROM {t}")] for t in tables]
    return state


async def test_reads_wrapped_limited_and_leaves_them_unseen(watched, make_gw, make_case) -> None:
    before = watched()
    assert before[0][0]["unseen"] == 3
    g = make_gw()
    res = await g.call("mcp:local", "changes", {"case": "c1"})
    assert res["ok"] and res["preamble"].startswith("Collected data")
    first = res["data"]["changes"][0]
    assert first["id"] == 3 and first["ts"] == 300.0
    assert all(set(first[k]) == {"untrusted"} for k in ("subject", "kind", "attr", "module", "old"))
    assert set(first["new"]["_pairs"][0]["key"]) == {"untrusted"}           # hostile keys are wrapped too
    assert "\x1b" not in json.dumps(res) and "\\u202e" not in json.dumps(res)
    watch, = unwrap(res["data"])["watches"]
    assert watch["not_checked"][0]["code"] == "offline" and set(watch) == {
        "id", "entity_id", "last_run", "not_checked"}

    async def ids(**kw) -> list[int]:
        res = await g.call("mcp:local", "changes", {"case": "c1", **kw})
        return [c["id"] for c in res["data"]["changes"]]
    assert await ids(since=100) == [3, 2] and await ids(limit=1) == [3] and await ids(since=10**12) == []
    for bad in ({"since": -1}, {"since": "1"}, {"since": 1.5}, {"limit": 0}, {"limit": 501}, {"up_to": 3},
                {"seen": True}):
        assert not (await g.call("mcp:local", "changes", {"case": "c1", **bad}))["ok"], bad
    make_case("closed", allow_external_llm=False)
    assert not (await g.call("mcp:local", "changes", {"case": "closed"}))["ok"]
    assert (await g.call("ai:ollama", "changes", {"case": "closed"}))["ok"]
    assert watched() == before


async def test_no_tool_call_touches_a_watch(watched, make_gw, opener) -> None:
    before = watched()
    g = make_gw(allow_direct=True, allow_active=True, max_calls_per_minute=1000)
    args = {"case": "c1", "entity_id": DOM, "modules": ["test.passive"], "every": "daily", "watch_id": 1}
    for actor in ("mcp:local", "ai:ollama", "ai:anthropic"):
        for name in NAMES:
            for a in (args, {"case": "c1"}, {}):
                assert not (await g.call(actor, name, a))["ok"], name
        # extra arguments of the tools that do exist
        for name in T.TOOLS:
            a = {"case": "c1", "watch_id": 1, "action": "watch"}
            assert not (await g.call(actor, name, a))["ok"], name
        for action in ("watch", "watch.add", "run_watch"):
            assert not (await g.call(actor, "request_active", {
                "case": "c1", "action": action, "target": DOM, "level": "direct", "reason": "x"}))["ok"]
    for actor in ("cli", "gui", "system", "mcp:cli\n", "human"):            # no one else can be played
        assert not (await g.call(actor, "changes", {"case": "c1"}))["ok"]
    # an ordinary run of the watched entity by an AI is not a check
    assert (await g.call("mcp:local", "pivot_passive", {"case": "c1", "entity_id": DOM,
                                                        "modules": ["test.passive"]}))["ok"]
    assert watched() == before
    # not even with an approval that a person has given
    with opener("c1") as c:
        for i, what in enumerate(({"action": "watch"}, {"action": "run_watch", "watch_id": 1})):
            ap = c.create_approval(actor="mcp:local", tool="watch:add", reason="x", args={
                "target": DOM, "level": "direct", "modules": ["test.direct"], "entity": DOM, **what})
            c.resolve_approval(ap["id"], True, "cli" if i else "gui")
            res = await g.call("mcp:local", "run_approved", {"case": "c1", "approval_id": ap["id"]})
            assert not res["ok"] and "malformed" in json.dumps(res)
    assert watched() == before


async def test_engine_refuses_ai_actors(watched, opener) -> None:
    before = watched()
    with opener("c1") as c:
        for actor in ("mcp:local", "mcp:osint-ai", "ai:ollama", "ai:anthropic"):
            with pytest.raises(PermissionError):
                c.add_watch(DOM, modules=["test.passive"], every="weekly", actor=actor)
            with pytest.raises(PermissionError):
                c.remove_watch(1, actor=actor)
            with pytest.raises(PermissionError):
                async for _ in c.run_watch(1, actor=actor):
                    pass
    assert watched() == before


async def test_socket_and_mcp_server(watched, make_gw) -> None:
    from mcp import Client
    before = watched()
    d = Path(tempfile.mkdtemp(prefix="chg", dir="/tmp"))
    (d / "rt").mkdir(mode=0o700)
    server = GatewayServer(make_gw(max_calls_per_minute=1000), d / "rt" / "gateway.sock", uids={os.getuid()},
                           acl=False)
    await server.start()
    try:
        params = {"case": "c1", "entity_id": DOM, "watch_id": 1, "actor": "cli"}
        lines = [{"jsonrpc": "2.0", "id": n, "method": m, "params": params} for n, m in enumerate(
            ("watch/add", "watch/run", "watch/remove", "changes/seen", "add_watch", "run_due"))]
        lines += [{"jsonrpc": "2.0", "id": 9, "method": "tools/call", "actor": "cli", "params": {
            "name": n, "arguments": params, "actor": "cli", "client": "gui"}} for n in NAMES]
        answers = []
        for line in lines:
            answers += await _raw(server.path, json.dumps(line).encode() + b"\n")
        assert len(answers) == len(lines)
        assert all("error" in a or a["result"]["ok"] is False for a in answers)
        async with Client(build_server(Forwarder(GatewayClient(server.path, client="claude")))) as client:
            tools = {t.name for t in (await client.list_tools()).tools}
            assert "changes" in tools and not {n for n in tools if "watch" in n or "seen" in n}
            assert (await client.call_tool("changes", {"case": "c1"})).is_error is False
            for name in ("add_watch", "run_watch", "remove_watch"):
                assert (await client.call_tool(name, {"case": "c1"})).is_error is True
    finally:
        await server.close()
        shutil.rmtree(d, ignore_errors=True)
    assert watched() == before


async def test_what_is_gone_is_said_with_the_entity(watched, make_gw, opener) -> None:
    old = "domain:ns1.example.com"
    with opener("c1") as c:
        c.store.upsert_entity(Entity("domain", "ns1.example.com", last_seen=5.0))
        with c.store.tx() as t:
            t.execute("INSERT INTO changes(watch_id, entity_id, run_id, ts, module, kind, subject) VALUES"
                      " (1,?,'r',400,'m','removed',?)", (DOM, old))
    g = make_gw()
    got = unwrap((await g.call("mcp:local", "entity_get", {"case": "c1", "entity_id": old}))["data"])
    assert got["gone"] == [{"id": old, "since": 400.0, "module": "m", "watch_id": 1}]
    got = unwrap((await g.call("mcp:local", "graph_query", {"case": "c1"}))["data"])
    assert [x["id"] for x in got["gone"]] == [old]
    got = unwrap((await g.call("mcp:local", "changes", {"case": "c1", "limit": 1}))["data"])
    assert got["changes"][0]["role"] == ""


async def test_chat_in_studio(watched, make_gw, opener) -> None:
    providers.set_provider("anthropic", enabled=True)
    before = watched()
    rec = Recorder([ok(anthropic_tool_turn("changes", {"limit": 2})),
                    ok(anthropic_tool_turn("add_watch", {"entity_id": DOM})),
                    ok(anthropic_tool_turn("run_watch", {"watch_id": 1})), ok(anthropic_text("Done."))])
    session = ChatSession("c1", "anthropic", gateway=make_gw(), transport=httpx.MockTransport(rec),
                          key_lookup=lambda _p: "k" * 20, case_opener=opener)
    results = [e["result"] for e in await collect(session) if e["type"] == "tool_result"]
    assert [r["ok"] for r in results] == [True, False, False]
    assert watched() == before


def test_the_code_of_the_gateway_names_none_of_it() -> None:
    methods = {n.removeprefix("_t_") for n in dir(P.PolicyGateway) if n.startswith("_t_")}
    assert methods == set(T.TOOLS)          # the only ones that `call` can reach
    for path in Path(osint_os.ai.__file__).parent.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            words = {getattr(node, "attr", None), getattr(node, "id", None), getattr(node, "name", None)}
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                words.add(node.value)
            assert not words & FORBIDDEN, (path.name, words & FORBIDDEN)
            if isinstance(node, ast.ImportFrom):
                assert (node.module or "").split(".")[-1] not in ("watch", "cli", "studio"), path.name
                assert not {a.name for a in node.names} & {"watch", "cli", "studio"}, path.name


def test_the_policy_file_of_the_image_offers_it() -> None:
    f = Path(__file__).resolve().parents[3] / "os/overlay/includes.chroot/etc/osint-os/policy.toml"
    assert tomllib.loads(f.read_text())["gateway"]["tools"] == list(T.TOOL_NAMES)
