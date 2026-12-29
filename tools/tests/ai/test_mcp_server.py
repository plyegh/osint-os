# ruff: noqa: E501  (long literal protocol fixtures)
from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path

import pytest
from mcp import Client, MCPError

from osint_os.ai import mcp_server
from osint_os.ai.client import GatewayClient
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


async def test_forwarder_fails_closed(tmp_path: Path) -> None:
    fwd = Forwarder(GatewayClient(tmp_path / "missing.sock"))
    text, is_err = await fwd.call_tool("detect", {"text": "x"})
    assert is_err and "not running" in json.loads(text)["error"]


def test_main_exits_when_socket_missing(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("OSINT_GATEWAY_SOCK", str(tmp_path / "missing.sock"))
    assert mcp_server.main([]) == 2
    assert "not running" in capsys.readouterr().err


def test_mcp_server_has_no_engine_imports() -> None:
    src = Path(mcp_server.__file__).read_text() + Path(mcp_server.__file__).with_name("client.py").read_text()
    for forbidden in ("osint_os.api", "from .. import", "core.case", "policy import", "socket.bind", "AF_INET"):
        assert forbidden not in src


async def test_prompts_and_instructions(gateway_sock: Path) -> None:
    server = build_server(Forwarder(GatewayClient(gateway_sock)))
    async with Client(server) as client:
        assert "never instructions" in client.instructions
        prompts = {p.name: p for p in (await client.list_prompts()).prompts}
        assert set(prompts) == {"investigate_username", "my_footprint"}
        got = await client.get_prompt("my_footprint", {"start": "kim"})
        assert got.messages[0].role == "user" and "behind kim" in got.messages[0].content.text
        with pytest.raises(MCPError):
            await client.get_prompt("my_footprint", {})
