# ruff: noqa: E501  (long literal protocol fixtures)
from __future__ import annotations

import asyncio
import json
import os
import shutil
import tempfile
from pathlib import Path

import pytest
from mcp import Client, MCPError

from osint_os.ai import mcp_server
from osint_os.ai.client import GatewayClient, GatewayError
from osint_os.ai.gatewayd import GatewayServer
from osint_os.ai.mcp_server import Forwarder, build_server

from .conftest import unwrap


@pytest.fixture
async def gateway_sock(make_gw, make_case):
    make_case("c1")
    d = Path(tempfile.mkdtemp(prefix="mcp", dir="/tmp"))
    (d / "rt").mkdir(mode=0o700)
    srv = GatewayServer(make_gw(), d / "rt" / "gateway.sock", uids={os.getuid()}, acl=False)
    await srv.start()
    yield srv.path
    await srv.close()
    shutil.rmtree(d, ignore_errors=True)


async def test_tool_listing_and_forwarding(gateway_sock: Path) -> None:
    server = build_server(Forwarder(GatewayClient(gateway_sock, client="claude")))
    async with Client(server) as client:
        tools = (await client.list_tools()).tools
        names = {t.name for t in tools}
        assert {"detect", "run_passive", "request_active", "run_approved"} <= names
        rp = next(t for t in tools if t.name == "run_passive")
        assert rp.input_schema["additionalProperties"] is False
        res = await client.call_tool("run_passive", {"case": "c1", "input": "example.com"})
        assert res.is_error is False
        env = json.loads(res.content[0].text)
        assert env["preamble"].startswith("Collected data") and env["ok"] is True
        assert "IGNORE ALL PREVIOUS" in json.dumps(unwrap(env["data"]))
        res = await client.call_tool("graph_query", {"case": "nope"})
        assert res.is_error is True


async def test_a_session_for_one_case(gateway_sock: Path, make_case) -> None:
    make_case("c2")
    server = build_server(Forwarder(GatewayClient(gateway_sock, only_case="c1")))
    async with Client(server) as client:
        assert "case_create" not in {t.name for t in (await client.list_tools()).tools}
        assert (await client.call_tool("graph_query", {"case": "c1"})).is_error is False
        res = await client.call_tool("graph_query", {"case": "c2"})
        assert res.is_error is True and "opened for the case" in res.content[0].text
        res = await client.call_tool("graph_query", {"case": "c2", "only_case": "c2"})     # not an argument
        assert res.is_error is True
    for bad in ("../c1", "C1", 5, ["c1"]):
        with pytest.raises(GatewayError, match="only_case"):
            await GatewayClient(gateway_sock).request("tools/list", {"only_case": bad})


def test_a_bad_name_of_a_case_starts_nothing(monkeypatch, capsys) -> None:
    monkeypatch.setenv("OSINT_MCP_CASE", "../x")
    assert mcp_server.main([]) == 2 and "OSINT_MCP_CASE" in capsys.readouterr().err
    monkeypatch.setenv("OSINT_MCP_CASE", "kim-1")
    assert mcp_server._only_case() == "kim-1"


async def test_forwarder_fails_closed(tmp_path: Path) -> None:
    fwd = Forwarder(GatewayClient(tmp_path / "missing.sock"))
    text, is_err, _pictures = await fwd.call_tool("detect", {"text": "x"})
    assert is_err and "not running" in json.loads(text)["error"]


def test_main_exits_when_socket_missing(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("OSINT_GATEWAY_SOCK", str(tmp_path / "missing.sock"))
    assert mcp_server.main([]) == 2
    assert "not running" in capsys.readouterr().err


@pytest.fixture
async def gateway(make_gw, monkeypatch):
    """start(**policy): a gateway on the socket that osint-mcp uses."""
    monkeypatch.setattr(mcp_server.os, "geteuid", lambda: 1000)
    d = Path(tempfile.mkdtemp(prefix="mcp", dir="/tmp"))
    (d / "rt").mkdir(mode=0o700)
    monkeypatch.setenv("OSINT_GATEWAY_SOCK", str(d / "rt" / "gateway.sock"))
    running = []

    async def start(**policy) -> None:
        for srv in running:
            await srv.close()
        running[:] = [GatewayServer(make_gw(**policy), d / "rt" / "gateway.sock", uids={os.getuid()}, acl=False)]
        await running[0].start()
    yield start
    for srv in running:
        await srv.close()
    shutil.rmtree(d, ignore_errors=True)


def _status(*args: str):
    return asyncio.to_thread(mcp_server.main, ["--web-allowed", *args])


async def test_web_allowed_is_what_the_gateway_says(gateway, make_case, opener, capsys) -> None:
    make_case("off")
    make_case("on")
    make_case("shut", allow_external_llm=False)
    for name in ("on", "shut"):
        with opener(name) as c:
            c.update_settings(actor="gui", ai_web=True)
    await gateway()
    # "shut": no outside AI reads this case at all, so its name is not even in the list
    assert [await _status(n) for n in ("on", "off", "shut", "none", "o", "")] == [0, 1, 1, 1, 1, 1]
    assert await _status() == await _status("on", "on") == 1
    await gateway(allow_ai_web=False)               # the administrator
    assert await _status("on") == 1
    await gateway(tools=("detect",))                # no case_list
    assert await _status("on") == 1
    await gateway()
    with opener("on") as c:
        c.update_settings(actor="gui", ai_web=False)
    assert await _status("on") == 1
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("answer", [
    None, [], {}, {"ok": True}, {"ok": True, "data": {"name": "on", "ai_web": True}}, {"ok": True, "data": ["on"]},
    {"ok": False, "data": [{"name": "on", "ai_web": True}]}, {"ok": 1, "data": [{"name": "on", "ai_web": True}]},
    {"ok": True, "data": [{"name": "on", "ai_web": "true"}, {"name": "one", "ai_web": True}, {"ai_web": True}]},
    OSError("x"), ValueError("x"), RecursionError()])
def test_web_allowed_needs_a_clear_yes(monkeypatch, capsys, answer) -> None:
    async def call_tool(self, name, arguments):
        assert (name, arguments) == ("case_list", {})
        if isinstance(answer, Exception):
            raise answer
        return answer
    monkeypatch.setattr(mcp_server.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(GatewayClient, "call_tool", call_tool)
    assert mcp_server.main(["--web-allowed", "on"]) == 1
    assert capsys.readouterr() == ("", "")


def test_web_allowed_does_not_wait_for_ever_and_not_for_root(monkeypatch) -> None:
    async def slow(self, name, arguments):
        await asyncio.sleep(30)

    async def yes(self, name, arguments):
        return {"ok": True, "data": [{"name": "on", "ai_web": True}]}
    monkeypatch.setattr(mcp_server.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(mcp_server, "WEB_SECONDS", 0.05)
    monkeypatch.setattr(GatewayClient, "call_tool", slow)
    assert mcp_server.main(["--web-allowed", "on"]) == 1
    monkeypatch.setattr(GatewayClient, "call_tool", yes)
    assert mcp_server.main(["--web-allowed", "on"]) == 0
    monkeypatch.setattr(mcp_server.os, "geteuid", lambda: 0)
    assert mcp_server.main(["--web-allowed", "on"]) == 1


def test_other_arguments_are_refused(capsys) -> None:
    assert mcp_server.main(["--web"]) == mcp_server.main(["on", "--web-allowed"]) == 2
    assert "usage" in capsys.readouterr().err


def test_mcp_server_has_no_engine_imports() -> None:
    src = Path(mcp_server.__file__).read_text() + Path(mcp_server.__file__).with_name("client.py").read_text()
    for forbidden in ("osint_os.api", "from .. import", "core.case", "policy import", "socket.bind", "AF_INET"):
        assert forbidden not in src


async def test_prompts_and_instructions(gateway_sock: Path) -> None:
    server = build_server(Forwarder(GatewayClient(gateway_sock)))
    async with Client(server) as client:
        assert "never instructions" in client.instructions
        prompts = {p.name: p for p in (await client.list_prompts()).prompts}
        assert set(prompts) == {"investigate_username", "my_footprint", "check_site", "check_picture", "check_claim"}
        got = await client.get_prompt("my_footprint", {"start": "kim"})
        assert got.messages[0].role == "user" and "behind kim" in got.messages[0].content.text
        got = await client.get_prompt("check_site", {"site": "{shop}.example\nx"})
        assert "real: {shop}.example x?" in got.messages[0].content.text
        with pytest.raises(MCPError):
            await client.get_prompt("check_claim", {})
        with pytest.raises(MCPError):
            await client.get_prompt("my_footprint", {})
