"""M-4: case data goes to "local" Ollama only if the listener belongs to us or the ollama user.
L-5b: external providers fail closed when the engine proxy cannot be determined."""
from __future__ import annotations

import asyncio
import dataclasses
import ipaddress
import os
from pathlib import Path

import httpx
import pytest

from osint_os import config as engine_cfg
from osint_os.ai import providers as P

TCP = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:2CAA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   998        0 1 1
   1: 0100007F:2CAA 0100007F:D431 01 00000000:00000000 00:00000000 00000000   998        0 0 1
   2: 0100007F:D431 0100007F:2CAA 01 00000000:00000000 00:00000000 00000000  1000        0 2 1
"""


class FakeStream:
    def __init__(self, server=("127.0.0.1", 11434), client=("127.0.0.1", 0xD431)) -> None:
        self.info = {"server_addr": server, "client_addr": client}

    def get_extra_info(self, name):
        return self.info.get(name)


@pytest.fixture
def proc(tmp_path: Path) -> Path:
    (tmp_path / "net").mkdir()
    (tmp_path / "net" / "tcp").write_text(TCP)
    return tmp_path


def test_owner_allowed(proc: Path) -> None:
    assert P.check_ollama_owner(FakeStream(), proc=proc, allowed={998}) == 998


def test_owner_squatter_refused(proc: Path) -> None:
    # e.g. osint-ai (uid 998 here) bound 127.0.0.1:11434 before the real Ollama
    with pytest.raises(P.ProviderError, match="belongs to uid 998"):
        P.check_ollama_owner(FakeStream(), proc=proc, allowed={1000, 117})


def test_owner_unknown_fails_closed(proc: Path) -> None:
    with pytest.raises(P.ProviderError, match="cannot verify"):
        P.check_ollama_owner(FakeStream(client=("127.0.0.1", 1)), proc=proc, allowed={998})
    with pytest.raises(P.ProviderError):
        P.check_ollama_owner(FakeStream(server=None), proc=proc, allowed={998})


def test_allowed_uids_never_include_others() -> None:
    uids = P.ollama_allowed_uids()
    assert os.getuid() in uids and len(uids) <= 2


def test_loopback_only() -> None:
    P._loopback_only("localhost", ipaddress.ip_address("::1"))
    with pytest.raises(P.ProviderError):
        P._loopback_only("localhost", ipaddress.ip_address("93.184.215.14"))


@pytest.fixture
async def fake_ollama():
    received: list[bytes] = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        data = await reader.read(65536)
        if data:
            received.append(data)
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\n"
                         b'{"models":[]}')
            await writer.drain()
        writer.close()

    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    yield srv.sockets[0].getsockname()[1], received
    srv.close()
    await srv.wait_closed()


@pytest.mark.skipif(not Path("/proc/net/tcp").is_file(), reason="no /proc/net/tcp")
async def test_live_listener_of_other_uid_gets_no_bytes(fake_ollama) -> None:
    port, received = fake_ollama
    transport = P.ollama_transport(allowed={os.getuid() + 4242})   # we are NOT an allowed owner
    async with httpx.AsyncClient(transport=transport, trust_env=False) as c:
        with pytest.raises(P.ProviderError, match="refusing to send case data"):
            await c.post(f"http://127.0.0.1:{port}/api/chat", json={"messages": ["secret case data"]})
    await asyncio.sleep(0.05)
    assert received == []


@pytest.mark.skipif(not Path("/proc/net/tcp").is_file(), reason="no /proc/net/tcp")
async def test_live_listener_of_own_uid_ok(fake_ollama) -> None:
    port, received = fake_ollama
    async with httpx.AsyncClient(transport=P.ollama_transport(allowed={os.getuid()}),
                                 trust_env=False) as c:
        r = await c.get(f"http://127.0.0.1:{port}/api/tags")
    assert r.status_code == 200 and len(received) == 1


def test_make_adapter_ollama_uses_guarded_transport() -> None:
    a = P.make_adapter("ollama")
    assert isinstance(a.http._transport, httpx.AsyncHTTPTransport)
    assert type(a.http._transport).__name__ == "_GuardedTransport"


def test_external_provider_fails_closed(monkeypatch) -> None:
    def broken(*a, **kw):
        raise OSError("boom")
    monkeypatch.setattr(engine_cfg, "load_config", broken)
    with pytest.raises(P.ProviderError, match="refusing"):
        P.make_adapter("anthropic", key="k" * 20)


def test_external_provider_tor_without_proxy_refused(monkeypatch) -> None:
    base = engine_cfg.load_config([])
    monkeypatch.setattr(engine_cfg, "load_config",
                        lambda *a, **kw: dataclasses.replace(base, net_mode="tor", proxy=""))
    with pytest.raises(P.ProviderError, match="Tor mode"):
        P.make_adapter("openai", key="k" * 20)
    monkeypatch.setattr(engine_cfg, "load_config",
                        lambda *a, **kw: dataclasses.replace(base, net_mode="tor",
                                                             proxy="socks5://127.0.0.1:9050"))
    assert P.engine_proxy() == "socks5://127.0.0.1:9050"
