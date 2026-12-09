# ruff: noqa: E501  (long literal protocol fixtures)
from __future__ import annotations

import asyncio
import json
import os
import shutil
import tempfile
from pathlib import Path

import pytest

from osint_os.ai import gatewayd as gd
from osint_os.ai.client import GatewayClient, GatewayError, GatewayUnavailable
from osint_os.ai.gatewayd import GatewayServer

from .conftest import unwrap


@pytest.fixture
def sockdir():
    d = Path(tempfile.mkdtemp(prefix="gw", dir="/tmp"))   # short path (sun_path limit)
    yield d
    shutil.rmtree(d, ignore_errors=True)


async def _server(gw, sockdir: Path, **kw) -> GatewayServer:
    srv = GatewayServer(gw, sockdir / "rt" / "gateway.sock", acl=False, **kw)
    (sockdir / "rt").mkdir(mode=0o700)
    await srv.start()
    return srv


async def _raw(path: Path, payload: bytes) -> list[dict]:
    r, w = await asyncio.open_unix_connection(str(path), limit=gd.MAX_LINE * 2)
    w.write(payload)
    await w.drain()
    out = []
    try:
        while True:
            line = await asyncio.wait_for(r.readline(), 5)
            if not line:
                break
            out.append(json.loads(line))
            if len(out) >= payload.count(b"\n"):
                break
    finally:
        w.close()
    return out


async def test_list_and_call(make_gw, sockdir: Path) -> None:
    srv = await _server(make_gw(), sockdir, uids={os.getuid()})
    try:
        mode = os.stat(srv.path).st_mode & 0o777
        assert mode == 0o600 and (os.stat(srv.path.parent).st_mode & 0o777) == 0o700
        c = GatewayClient(srv.path, client="claude")
        names = [t["name"] for t in await c.list_tools()]
        assert "request_active" in names and not any("resolve" in n or n.startswith("approv") for n in names)
        res = await c.call_tool("detect", {"text": "example.com"})
        assert res["ok"] and unwrap(res["data"])[0]["type"] == "domain"
    finally:
        await srv.close()
    assert not srv.path.exists()


async def test_peer_credentials_rejected(make_gw, sockdir: Path) -> None:
    gw = make_gw()
    srv = await _server(gw, sockdir, uids={os.getuid() + 4242})        # our uid not allowed
    try:
        with pytest.raises(GatewayError):
            await GatewayClient(srv.path).call_tool("detect", {"text": "example.com"})
        log = Path(gw.log.path).read_text()
        assert "denied: peer credentials" in log
    finally:
        await srv.close()


async def test_protocol_errors_and_no_approval_method(make_gw, sockdir: Path) -> None:
    srv = await _server(make_gw(), sockdir, uids={os.getuid()})
    try:
        reqs = [b"not json\n",
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "approvals/approve",
                            "params": {"id": "apr-0000000000000000"}}).encode() + b"\n",
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "resolve_approval"}).encode() + b"\n",
                json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": []}).encode() + b"\n",
                json.dumps({"id": 4, "method": "ping"}).encode() + b"\n",
                json.dumps({"jsonrpc": "2.0", "id": 5, "method": "ping"}).encode() + b"\n"]
        out = await _raw(srv.path, b"".join(reqs))
        assert [o.get("error", {}).get("code") for o in out] == [-32700, -32601, -32601, -32602, -32600, None]
        assert out[-1]["result"] == {"pong": True}
        big = b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"' + b"a" * (gd.MAX_LINE + 10) + b'"}}\n'
        out = await _raw(srv.path, big)
        assert out and out[0]["error"]["message"] == "request too large"
    finally:
        await srv.close()


def test_actor_mapping(make_gw) -> None:
    srv = GatewayServer(make_gw(), Path("/nonexistent/x.sock"), uids={os.getuid(), 54321}, ai_uid_=54321,
                        acl=False)
    # the AI user can never claim an ai:* (local / Studio) actor or a weird client name
    assert srv._actor(54321, {"actor": "ai:ollama", "client": "claude"}) == "mcp:claude"
    assert srv._actor(54321, {"client": "Evil Client"}) == "mcp:unknown"
    assert srv._actor(os.getuid(), {"actor": "ai:ollama"}) == "ai:ollama"
    assert srv._actor(os.getuid(), {"actor": "gui", "client": "x"}) == "mcp:x"


def test_acl_encoding_roundtrip() -> None:
    entries = [(gd._USER_OBJ, 7, gd._UNDEFINED_ID), (gd._GROUP, 1, 1234), (gd._GROUP_OBJ, 0, gd._UNDEFINED_ID),
               (gd._MASK, 1, gd._UNDEFINED_ID), (gd._OTHER, 0, gd._UNDEFINED_ID)]
    raw = gd._acl_encode(entries)
    dec = gd._acl_decode(raw)
    assert [e[0] for e in dec] == sorted(e[0] for e in entries)
    assert (gd._GROUP, 1, 1234) in dec


def test_grant_group_acl(sockdir: Path) -> None:
    d = sockdir / "acl"
    d.mkdir(mode=0o700)
    try:
        gd.grant_group(d, 4242, 0o1)
    except OSError as e:
        pytest.skip(f"no POSIX ACL support here: {e}")
    dec = gd._acl_decode(os.getxattr(d, gd._ACL_XATTR))
    assert (gd._GROUP, 1, 4242) in dec and (gd._MASK, 1, gd._UNDEFINED_ID) in dec
    assert (gd._GROUP_OBJ, 0, gd._UNDEFINED_ID) in dec
    assert os.stat(d).st_mode & 0o777 == 0o710          # mask shows in group bits; others nothing
    gd.grant_group(d, 4242, 0o1)                          # idempotent
    assert sum(1 for e in gd._acl_decode(os.getxattr(d, gd._ACL_XATTR)) if e[0] == gd._GROUP) == 1


async def test_client_fails_closed_without_socket(tmp_path: Path) -> None:
    with pytest.raises(GatewayUnavailable, match="not running"):
        await GatewayClient(tmp_path / "missing.sock").list_tools()
    (tmp_path / "file").write_text("x")
    with pytest.raises(GatewayUnavailable, match="not a socket"):
        await GatewayClient(tmp_path / "file").list_tools()


async def test_refuses_symlinked_socket_dir(make_gw, sockdir: Path) -> None:
    (sockdir / "real").mkdir()
    (sockdir / "rt").mkdir()
    (sockdir / "rt" / "osint-os").symlink_to(sockdir / "real")
    srv = GatewayServer(make_gw(), sockdir / "rt" / "osint-os" / "gateway.sock", acl=False)
    with pytest.raises(PermissionError):
        await srv.start()
