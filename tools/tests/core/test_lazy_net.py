"""The network code is loaded and set up at the first request only, and is then exactly what it was before."""
from __future__ import annotations

import asyncio
import dataclasses
import socket
import ssl
import subprocess
import sys

import httpx
import pytest

from osint_os.core import net
from osint_os.core.case import Case
from osint_os.core.egress import EgressPolicy, check_connect_addr
from osint_os.core.module import EgressDenied, ModuleError
from osint_os.core.net import PolicyHttpClient, SharedNet
from osint_os.core.netguard import GuardedBackend, system_resolve

from . import dummies

NETWORK = ("httpx", "httpcore", "dns", "anyio", "osint_os.core.net", "osint_os.core.netguard")


@pytest.mark.parametrize("argv", [["detect", "example.com"], ["case", "list"], ["modules"]])
def test_commands_without_network_do_not_load_it(argv) -> None:
    code = ("import sys\nfrom osint_os import cli\nrc = cli.main(sys.argv[2:])\n"
            "print('LOADED', rc, [m for m in sys.argv[1].split(',') if m in sys.modules])")
    r = subprocess.run([sys.executable, "-c", code, ",".join(NETWORK), *argv], capture_output=True,
                       text=True, timeout=60)
    assert r.stdout.splitlines()[-1] == "LOADED 0 []", r.stderr


@pytest.fixture
def made(monkeypatch) -> dict[str, list]:
    """Records what the real constructors are given."""
    seen: dict[str, list] = {"backend": [], "transport": [], "client": []}
    real_backend, real_transport, real_client = net.GuardedBackend, net.guarded_transport, httpx.AsyncClient

    def backend(*a, **k):
        seen["backend"].append((a, k))
        return real_backend(*a, **k)

    def transport(*a, **k):
        seen["transport"].append((a, k, real_transport(*a, **k)))
        return seen["transport"][-1][2]

    def client(*a, **k):
        seen["client"].append((a, k))
        return real_client(*a, **k)
    monkeypatch.setattr(net, "GuardedBackend", backend)
    monkeypatch.setattr(net, "guarded_transport", transport)
    monkeypatch.setattr(net.httpx, "AsyncClient", client)
    return seen


def strict(ctx: ssl.SSLContext) -> bool:
    return (ctx.verify_mode is ssl.CERT_REQUIRED and ctx.check_hostname
            and ctx.minimum_version == ssl.TLSVersion.TLSv1_2)


@pytest.mark.parametrize("proxy, kind", [("", ""), ("socks5://127.0.0.1:9050", "tor"),
                                         ("http://127.0.0.1:3128", "other")])
async def test_client_has_the_guarded_transport_and_the_same_arguments(cfg, made, proxy, kind) -> None:
    c = dataclasses.replace(cfg, proxy=proxy, proxy_kind=kind)
    shared = SharedNet(c)
    assert made == {"backend": [], "transport": [], "client": []}
    client = shared.client
    assert shared.client is client and len(made["client"]) == 1         # one for the whole run

    limits = httpx.Limits(max_connections=c.concurrency * 2, max_keepalive_connections=8)
    args, given = made["client"][0]
    tls, transport = given.pop("verify"), given.pop("transport")
    assert args == () and strict(tls)
    assert given == {"proxy": proxy or None, "trust_env": False, "follow_redirects": False, "http2": False,
                     "timeout": httpx.Timeout(c.timeout, connect=c.connect_timeout), "limits": limits}
    assert isinstance(client.cookies.jar._policy, net._NoCookies)
    if proxy:
        assert transport is None and made["transport"] == []
    else:
        assert made["backend"] == [((check_connect_addr,), {"resolve": system_resolve})]
        (backend,), given, built = made["transport"][0]
        assert type(backend) is GuardedBackend and strict(given.pop("verify")) and given == {"limits": limits}
        assert transport is built is client._transport and len(made["transport"]) == 1
        assert built._pool._network_backend is backend and client._mounts == {}
    await shared.aclose()


async def test_the_first_request_refuses_what_it_refused_before(cfg, made, monkeypatch) -> None:
    connected: list[tuple] = []

    async def gai(self, host, port, *a, **kw):          # the check before the request sees a public address
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", port))]

    async def connect(self, factory, *a, **kw):
        connected.append((a, kw))
        raise OSError("no network in tests")
    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", gai)
    monkeypatch.setattr(asyncio.BaseEventLoop, "create_connection", connect)
    policy = dataclasses.replace(EgressPolicy.for_module(dummies.EgressModule, None),
                                 hosts=frozenset({"rebind.example.org", "127.0.0.1", "10.0.0.7"}))
    for address in ("127.0.0.1", "10.0.0.7", "169.254.169.254", "::1", "::ffff:127.0.0.1"):
        async def resolve(host: str, port: int, address: str = address) -> list[str]:
            return ["93.184.215.14", address]
        shared = SharedNet(cfg, resolve=resolve)
        with pytest.raises(EgressDenied):
            await PolicyHttpClient(shared, policy, 1000.0).get("https://rebind.example.org/")
        await shared.aclose()
    assert connected == [] and len(made["transport"]) == 5
    shared = SharedNet(cfg)
    for url in ("https://other.example.org/", "http://127.0.0.1/", "http://10.0.0.7/", "ftp://rebind.example.org/"):
        with pytest.raises((EgressDenied, ModuleError)):
            await PolicyHttpClient(shared, policy, 1000.0).get(url)
    assert connected == [] and len(made["client"]) == 5                 # refused before there is a client
    await shared.aclose()


async def test_no_client_after_the_end(cfg, made) -> None:
    shared = SharedNet(cfg)
    await shared.aclose()
    await shared.aclose()
    with pytest.raises(RuntimeError, match="closed"):
        _ = shared.client
    used = SharedNet(cfg)
    client = used.client
    await used.aclose()
    assert client.is_closed and used.client is client and len(made["client"]) == 1


async def test_a_run_of_offline_modules_makes_no_client(tmp_path, cfg, made) -> None:
    with Case.create(tmp_path / "cases", "c", config=cfg, registry={"test.good": dummies.GoodModule}) as case:
        evs = [ev async for ev in case.run("example.com")]
    assert evs[-1].data["status"] == "ok" and made["client"] == made["transport"] == []
