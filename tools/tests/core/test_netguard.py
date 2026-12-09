"""M-6: the anti-rebinding check runs at connect time, before any request byte is written."""
from __future__ import annotations

import asyncio
import dataclasses
import os
import socket
from pathlib import Path

import httpcore
import httpx
import pytest

from osint_os.core.egress import EgressPolicy, check_connect_addr
from osint_os.core.module import EgressDenied
from osint_os.core.net import PolicyHttpClient, SharedNet
from osint_os.core.netguard import GuardedBackend, guarded_transport, tcp_socket_uid, tcp_sockets

from .dummies import EgressModule


class RecordingBackend(httpcore.AsyncNetworkBackend):
    """Inner backend that must never be reached for a refused host."""

    def __init__(self, peer: tuple[str, int] = ("93.184.215.14", 443)) -> None:
        self.calls: list[tuple[str, int]] = []
        self.peer = peer
        self.closed = 0

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        self.calls.append((host, port))
        outer = self

        class S(httpcore.AsyncNetworkStream):
            async def read(self, max_bytes, timeout=None):
                return b""

            async def write(self, buffer, timeout=None):
                raise AssertionError("bytes written to a connection")

            async def aclose(self):
                outer.closed += 1

            def get_extra_info(self, info):
                return outer.peer if info == "server_addr" else None
        return S()

    async def sleep(self, seconds):
        return None


def resolver(*addrs: str):
    async def r(host: str, port: int) -> list[str]:
        return list(addrs)
    return r


@pytest.mark.parametrize("addrs", [("127.0.0.1",), ("10.0.0.7",), ("93.184.215.14", "192.168.1.1"),
                                   ("::1",), ("::ffff:127.0.0.1",), ("169.254.169.254",)])
async def test_rebinding_resolver_denied_before_connect(addrs) -> None:
    inner = RecordingBackend()
    be = GuardedBackend(check_connect_addr, resolve=resolver(*addrs), inner=inner)
    with pytest.raises(EgressDenied):
        await be.connect_tcp("rebind.example.org", 443)
    assert inner.calls == []                      # no TCP connection, so no bytes either


async def test_connects_to_vetted_ip_not_name() -> None:
    inner = RecordingBackend()
    be = GuardedBackend(check_connect_addr, resolve=resolver("93.184.215.14"), inner=inner)
    await be.connect_tcp("api.example.org", 443)
    assert inner.calls == [("93.184.215.14", 443)]


async def test_ip_literals_checked_and_peer_rechecked() -> None:
    inner = RecordingBackend()
    be = GuardedBackend(check_connect_addr, resolve=resolver(), inner=inner)
    for bad in ("127.0.0.1", "10.1.2.3", "::1"):
        with pytest.raises(EgressDenied):
            await be.connect_tcp(bad, 80)
    assert inner.calls == []
    with pytest.raises(EgressDenied):
        await be.connect_tcp("", 80)              # empty resolution -> denied
    # the connected peer is verified again (and the stream closed) before httpcore gets it
    inner2 = RecordingBackend(peer=("10.9.9.9", 443))
    be2 = GuardedBackend(check_connect_addr, resolve=resolver("93.184.215.14"), inner=inner2)
    with pytest.raises(EgressDenied):
        await be2.connect_tcp("api.example.org", 443)
    assert inner2.closed == 1


async def test_unix_sockets_refused() -> None:
    with pytest.raises(EgressDenied):
        await GuardedBackend(check_connect_addr).connect_unix_socket("/run/x.sock")


@pytest.fixture
async def local_server():
    """A real loopback HTTP server that records every byte it receives."""
    received: list[bytes] = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        data = await reader.readuntil(b"\r\n\r\n")
        received.append(data)
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        await writer.drain()
        writer.close()

    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    yield port, received
    srv.close()
    await srv.wait_closed()


async def test_rebinding_end_to_end_no_bytes_sent(cfg, local_server, monkeypatch) -> None:
    """First lookup (policy pre-check) says public, the connect-time lookup says 127.0.0.1:
    EgressDenied, and the local service never sees a single byte."""
    port, received = local_server

    async def gai(self, host, p, *a, **kw):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", p))]
    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", gai)
    shared = SharedNet(cfg, resolve=resolver("127.0.0.1"))
    assert not shared.proxied and not shared.via_proxy
    policy = dataclasses.replace(EgressPolicy.for_module(EgressModule, None),
                                 hosts=frozenset({"rebind.example.org"}),
                                 allowed_ports=frozenset({port}))
    http = PolicyHttpClient(shared, policy, 1000.0)
    try:
        with pytest.raises(EgressDenied):
            await http.get(f"http://rebind.example.org:{port}/api/pull")
    finally:
        await shared.aclose()
    await asyncio.sleep(0.05)
    assert received == []


async def test_pinned_connection_keeps_host_header(local_server) -> None:
    """The transport connects to the vetted IP but the request still names the host."""
    port, received = local_server
    be = GuardedBackend(lambda h, ip: None, resolve=resolver("127.0.0.1"))
    async with httpx.AsyncClient(transport=guarded_transport(be), trust_env=False) as c:
        r = await c.get(f"http://svc.example.org:{port}/x")
    assert r.status_code == 200 and r.text == "ok"
    assert f"host: svc.example.org:{port}".encode() in received[0].lower()


def test_proxy_kinds(cfg) -> None:
    tor = SharedNet(dataclasses.replace(cfg, proxy="socks5://127.0.0.1:9050", proxy_kind="tor"))
    other = SharedNet(dataclasses.replace(cfg, proxy="http://127.0.0.1:3128", proxy_kind="other"))
    assert tor.proxied and not tor.via_proxy
    assert other.via_proxy and not other.proxied


async def test_other_proxy_keeps_dns_check(monkeypatch) -> None:
    async def gai(self, host, p, *a, **kw):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.7", p))]
    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", gai)
    p = EgressPolicy(module="m", hosts=frozenset({"x.example.org"}), via_proxy=True)
    with pytest.raises(EgressDenied):
        await p.check_resolved("x.example.org", 443)
    p.check_peer(("127.0.0.1", 3128))            # the peer is the proxy itself: not checkable
    with pytest.raises(EgressDenied):
        p.check_url("http://127.0.0.1/")          # static checks always apply


# --------------------------------------------------------------------------- /proc/net/tcp
TCP = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:2CAA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   998        0 1 1
   1: 0100007F:2CAA 0100007F:D431 01 00000000:00000000 00:00000000 00000000   998        0 0 1
   2: 0100007F:D431 0100007F:2CAA 01 00000000:00000000 00:00000000 00000000  1000        0 2 1
"""
_REST = "00000000:00000000 00:00000000 00000000"
TCP6 = (" sl local_address remote_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
        f"0: 0000000000000000FFFF00000100007F:2CAA 0000000000000000FFFF00000100007F:D432 01 {_REST} 117 0\n"
        f"1: 00000000000000000000000001000000:2CAA 00000000000000000000000001000000:D433 01 {_REST} 999 0\n")


def fake_proc(tmp_path: Path) -> Path:
    (tmp_path / "net").mkdir()
    (tmp_path / "net" / "tcp").write_text(TCP)
    (tmp_path / "net" / "tcp6").write_text(TCP6)
    return tmp_path


def test_tcp_socket_uid_fixture(tmp_path: Path) -> None:
    proc = fake_proc(tmp_path)
    assert len(list(tcp_sockets(proc))) == 5
    # server side of 127.0.0.1:54321 -> 127.0.0.1:11434 is uid 998 (not the client's 1000)
    assert tcp_socket_uid(("127.0.0.1", 11434), ("127.0.0.1", 0xD431), proc=proc) == 998
    # dual-stack listener: IPv4-mapped entries in tcp6 are folded to IPv4
    assert tcp_socket_uid(("127.0.0.1", 11434), ("127.0.0.1", 0xD432), proc=proc) == 117
    assert tcp_socket_uid(("::1", 11434), ("::1", 0xD433), proc=proc) == 999
    assert tcp_socket_uid(("127.0.0.1", 11434), ("127.0.0.1", 1), proc=proc) is None
    assert tcp_socket_uid(("127.0.0.1", 11434), ("127.0.0.1", 0xD431), proc=tmp_path / "nope") is None


@pytest.mark.skipif(not Path("/proc/net/tcp").is_file(), reason="no /proc/net/tcp")
async def test_tcp_socket_uid_live() -> None:
    async def hold(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        await r.read()
        w.close()
    srv = await asyncio.start_server(hold, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    _r, w = await asyncio.open_connection("127.0.0.1", port)
    try:
        client = w.get_extra_info("sockname")
        assert tcp_socket_uid(("127.0.0.1", port), (client[0], client[1])) == os.getuid()
    finally:
        w.close()
        srv.close()
        await srv.wait_closed()
