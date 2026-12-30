# ruff: noqa: E501  (long literal protocol fixtures)
from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shutil
import socket
import subprocess
import sys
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
    # M-5: the actor comes from SO_PEERCRED only
    assert srv._actor(54321) == "mcp:osint-ai"
    assert srv._actor(os.getuid()) == "mcp:local"


async def test_client_supplied_actor_ignored(make_gw, sockdir: Path) -> None:
    gw = make_gw()
    srv = await _server(gw, sockdir, uids={os.getuid()})
    try:
        for params in ({"actor": "ai:ollama", "client": "claude"}, {"actor": "gui"}, {"client": "codex"}):
            req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "detect", "arguments": {"text": "example.com"}, **params}}
            out = await _raw(srv.path, json.dumps(req).encode() + b"\n")
            assert out[0]["result"]["ok"]
        log = Path(gw.log.path).read_text()
        assert "mcp:local" in log and "ai:ollama" not in log and "mcp:claude" not in log
        assert '"gui"' not in log and "mcp:codex" not in log
    finally:
        await srv.close()


@pytest.fixture
def rdv(sockdir: Path, monkeypatch):
    """A fake /run/osint-gw owned by us (the real one is root-owned)."""
    base = sockdir / "osint-gw"
    base.mkdir(mode=0o755)
    os.chmod(base, 0o755)
    d = base / str(os.getuid())
    d.mkdir(mode=0o755)
    monkeypatch.setattr(gd, "GW_BASE", base)
    monkeypatch.setattr(gd, "_RDV_PARENT_UID", os.getuid())
    monkeypatch.setattr(gd, "_gw_gid", lambda: os.getgid())
    rt = sockdir / "xdg"
    rt.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt))
    monkeypatch.delenv("OSINT_GATEWAY_SOCK", raising=False)
    return d


async def test_rendezvous_dir_layout(make_gw, rdv: Path) -> None:
    assert gd.default_socket_path() == rdv / "gateway.sock"
    srv = GatewayServer(make_gw(), gd.default_socket_path(), uids={os.getuid()})
    await srv.start()
    try:
        st_d, st_s = os.stat(rdv), os.stat(srv.path)
        assert st_d.st_mode & 0o7777 == 0o2710            # group traverse only, setgid, others nothing
        assert st_s.st_mode & 0o777 == 0o660 and st_s.st_gid == os.getgid()
        assert (await GatewayClient(srv.path).request("ping")) == {"pong": True}
        # the investigator's runtime dir is never touched
        assert os.stat(os.environ["XDG_RUNTIME_DIR"]).st_mode & 0o777 == 0o700
        with contextlib.suppress(OSError):
            assert os.getxattr(os.environ["XDG_RUNTIME_DIR"], gd._ACL_XATTR) is None
    finally:
        await srv.close()


async def test_rendezvous_parent_must_be_safe(make_gw, rdv: Path) -> None:
    os.chmod(rdv.parent, 0o777)
    with pytest.raises(PermissionError):
        await GatewayServer(make_gw(), rdv / "gateway.sock", uids={os.getuid()}).start()


async def test_rendezvous_symlink_refused(make_gw, rdv: Path, sockdir: Path) -> None:
    rdv.rmdir()
    (sockdir / "elsewhere").mkdir()
    rdv.symlink_to(sockdir / "elsewhere")
    with pytest.raises(PermissionError):
        await GatewayServer(make_gw(), rdv / "gateway.sock", uids={os.getuid()}).start()


def test_default_socket_fallback(rdv: Path, monkeypatch) -> None:
    rdv.rmdir()
    assert gd.default_socket_path() == Path(os.environ["XDG_RUNTIME_DIR"]) / "osint-os" / "gateway.sock"
    monkeypatch.setenv("OSINT_GATEWAY_SOCK", "/x/y.sock")
    assert gd.default_socket_path() == Path("/x/y.sock")


def test_client_default_is_rendezvous() -> None:
    from osint_os.ai import client
    assert client.DEFAULT_SOCK == "/run/osint-gw/1000/gateway.sock"


def test_legacy_runtime_acl_removed(rdv: Path) -> None:
    rt = Path(os.environ["XDG_RUNTIME_DIR"])
    try:
        gd.grant_group(rt, 4242, 0o1)
    except OSError as e:
        pytest.skip(f"no POSIX ACL support here: {e}")
    gd.cleanup_legacy_acls(4242)
    with pytest.raises(OSError):
        os.getxattr(rt, gd._ACL_XATTR)
    assert os.stat(rt).st_mode & 0o777 == 0o700
    # with another named entry present only ours is removed and the mask is recomputed
    gd.grant_group(rt, 4242, 0o1)
    gd.grant_group(rt, 4343, 0o5)
    assert gd.revoke_group(rt, 4242) and not gd.revoke_group(rt, 4242)
    dec = gd._acl_decode(os.getxattr(rt, gd._ACL_XATTR))
    assert (gd._GROUP, 5, 4343) in dec and not any(e[2] == 4242 for e in dec)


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


async def test_ai_uid_connection_cap(make_gw, sockdir: Path) -> None:
    """L-2: one osint-ai process cannot hold every gateway connection."""
    srv = await _server(make_gw(), sockdir, uids={os.getuid()}, ai_uid_=os.getuid())
    held = []
    try:
        for _ in range(gd.MAX_CONNECTIONS_AI):
            r, w = await asyncio.open_unix_connection(str(srv.path))
            w.write(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
            assert json.loads(await asyncio.wait_for(r.readline(), 5))["result"] == {"pong": True}
            held.append(w)
        r, w = await asyncio.open_unix_connection(str(srv.path))
        try:                                                           # rejected
            w.write(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
            assert await asyncio.wait_for(r.readline(), 5) == b""
        except ConnectionError:
            pass
        w.close()
        held.pop().close()
        await asyncio.sleep(0.05)
        r, w = await asyncio.open_unix_connection(str(srv.path))
        w.write(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
        assert json.loads(await asyncio.wait_for(r.readline(), 5))["result"] == {"pong": True}
        held.append(w)
    finally:
        for w in held:
            w.close()
        await srv.close()


_SECCOMP = r'''
"""Emulates systemd's RestrictSUIDSGID=yes: chmod/mkdir/open with a set-uid/set-gid mode -> EPERM,
openat2 -> ENOSYS. argv: <gateway base dir>"""
import asyncio, ctypes, os, platform, struct, sys
NR = {"x86_64": {90: 1, 91: 1, 268: 2, 452: 2, 83: 1, 258: 2, 2: 2, 257: 3, 437: None},
      "aarch64": {52: 1, 53: 2, 452: 2, 34: 2, 56: 3, 437: None}}[platform.machine()]
LD, JEQ, JSET, RET = 0x20, 0x15, 0x45, 0x06
prog = []
for nr, arg in NR.items():
    prog += [(LD, 0, 0, 0)]                                     # syscall number
    if arg is None:
        prog += [(JEQ, 0, 1, nr), (RET, 0, 0, 0x50000 | 38)]
    else:                                                       # low word of the mode argument
        prog += [(JEQ, 0, 3, nr), (LD, 0, 0, 16 + 8 * arg), (JSET, 0, 1, 0o6000), (RET, 0, 0, 0x50000 | 1)]
prog.append((RET, 0, 0, 0x7FFF0000))
raw = ctypes.create_string_buffer(b"".join(struct.pack("<HBBI", *p) for p in prog))
class Fprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
libc = ctypes.CDLL(None, use_errno=True)
fp = Fprog(len(prog), ctypes.addressof(raw))
if libc.prctl(38, 1, 0, 0, 0) or libc.prctl(22, 2, ctypes.byref(fp), 0, 0):
    print("no seccomp"); sys.exit(77)

from pathlib import Path
from osint_os.ai import gatewayd as gd
from osint_os.ai.client import GatewayClient
gd.GW_BASE, gd._RDV_PARENT_UID, gd._gw_gid = Path(sys.argv[1]), os.getuid(), os.getgid
d = gd.rendezvous_dir()
try:
    os.chmod(d, 0o2710)
    sys.exit("filter does not work")
except PermissionError:
    pass
async def main():
    srv = gd.GatewayServer(gd.PolicyGateway(), gd.default_socket_path(), uids={os.getuid()})
    await srv.start()
    print(oct(os.stat(srv.path).st_mode & 0o7777), (await GatewayClient(srv.path).request("ping")))
    c = GatewayClient(srv.path)
    print((await c.call_tool("case_create", {"name": "c1"}))["ok"],
          (await c.call_tool("graph_query", {"case": "c1"}))["ok"])
    await srv.close()
asyncio.run(main())
'''


@pytest.mark.parametrize("mode", [0o2710, 0o755])
def test_starts_under_restrict_suid_sgid(sockdir: Path, tmp_path: Path, mode: int) -> None:
    """H-2: the shipped unit's RestrictSUIDSGID=yes is a seccomp filter; the daemon must start."""
    base = sockdir / "gw"
    base.mkdir()
    os.chmod(base, 0o755)
    d = base / str(os.getuid())
    d.mkdir()
    os.chmod(d, mode)
    script = tmp_path / "seccomp_gw.py"
    script.write_text(_SECCOMP)
    env = {k: v for k, v in os.environ.items() if k != "OSINT_GATEWAY_SOCK"}
    env |= {"XDG_RUNTIME_DIR": str(sockdir), "HOME": str(tmp_path), "OSINT_CASES_DIR": str(tmp_path / "cases"),
            "PYTHONPATH": str(Path(gd.__file__).parents[2])}
    r = subprocess.run([sys.executable, str(script), str(base)], capture_output=True, text=True, env=env,
                       timeout=60, check=False)
    if r.returncode == 77:
        pytest.skip("seccomp not available")
    if mode == 0o2710:
        assert r.returncode == 0, r.stderr
        assert r.stdout.splitlines() == ["0o660 {'pong': True}", "True True"]
    else:                                     # wrong layout: refuse, and say what repairs it
        assert r.returncode != 0 and "systemd-tmpfiles --create osint-gw.conf" in r.stderr


async def test_dead_gateway_is_reported_with_one_next_step(make_gw, sockdir: Path, tmp_path: Path, monkeypatch) -> None:
    from osint_os.ai.client import START_CMD, gateway_problem
    stale = sockdir / "stale.sock"
    s = socket.socket(socket.AF_UNIX)
    s.bind(str(stale))
    s.close()                                  # the file stays, nobody listens
    for path in (tmp_path / "missing.sock", stale):
        msg = await asyncio.to_thread(gateway_problem, path)
        assert "not running" in msg and msg.count("systemctl") == 1 and msg.endswith(START_CMD)
    monkeypatch.setenv("LC_ALL", "ko_KR.UTF-8")
    msg = await asyncio.to_thread(gateway_problem, stale)
    assert "꺼져 있습니다" in msg and "investigator" not in msg and msg.endswith(START_CMD)
    srv = await _server(make_gw(), sockdir, uids={os.getuid()})
    try:
        assert await asyncio.to_thread(gateway_problem, srv.path) is None
    finally:
        await srv.close()
