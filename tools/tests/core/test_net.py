from __future__ import annotations

import asyncio
import dataclasses
import gzip
import socket

import httpx
import pytest

from osint_os import USER_AGENT
from osint_os.core.egress import EgressPolicy
from osint_os.core.module import EgressDenied, ModuleError
from osint_os.core.net import PolicyDnsResolver, PolicyHttpClient, SharedNet

from .dummies import EgressModule


class Body(httpx.AsyncByteStream):
    """Unread streamed body, like a real network response (chunked)."""

    def __init__(self, data: bytes, chunk: int = 65536) -> None:
        self.data, self.chunk = data, chunk

    async def __aiter__(self):
        for i in range(0, len(self.data), self.chunk):
            yield self.data[i:i + self.chunk]


class FakeStream:
    def __init__(self, addr):
        self.addr = addr

    def get_extra_info(self, name):
        return self.addr if name == "server_addr" else None


PUBLIC = ("93.184.215.14", 443)


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    table = {"api.example.org": "93.184.215.14", "cdn.example.org": "93.184.215.15",
             "evil.example.org": "10.0.0.7"}

    async def gai(self, host, port, *a, **kw):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (table[host], port))]
    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", gai)


def make_client(cfg, handler, *, hosts=("api.example.org", "cdn.example.org", "evil.example.org"),
                proxied=False):
    shared = SharedNet(cfg, transport=httpx.MockTransport(handler))
    shared.proxied = proxied
    policy = dataclasses.replace(EgressPolicy.for_module(EgressModule, None), hosts=frozenset(hosts),
                                 proxied=proxied)
    return shared, PolicyHttpClient(shared, policy, 1000.0)


def ok_response(request: httpx.Request, body=b"ok", status=200, headers=None, peer=PUBLIC):
    return httpx.Response(status, headers=headers or {}, stream=Body(body),
                          extensions={"network_stream": FakeStream(peer)})


async def test_get_ok_sets_ua_and_no_cookies(cfg) -> None:
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return ok_response(req, b'{"a":1}', headers={"set-cookie": "sid=1; Path=/",
                                                     "content-type": "application/json"})
    shared, http = make_client(cfg, handler)
    r = await http.get("https://api.example.org/x", params={"q": "a b"}, headers={"X-Key": "k"})
    await http.get("https://api.example.org/y")
    assert r.status == 200 and r.json() == {"a": 1} and not r.truncated
    assert r.url == "https://api.example.org/x?q=a+b"
    assert seen[0].headers["user-agent"] == USER_AGENT and seen[0].headers["x-key"] == "k"
    assert "cookie" not in seen[1].headers
    await shared.aclose()


async def test_forbidden_headers(cfg) -> None:
    shared, http = make_client(cfg, ok_response)
    for h in ({"Host": "x"}, {"User-Agent": "spoof"}, {"X-A": "a\r\nInjected: 1"}):
        with pytest.raises(EgressDenied):
            await http.get("https://api.example.org/", headers=h)
    await shared.aclose()


async def test_rebinding_peer_check(cfg) -> None:
    shared, http = make_client(cfg, lambda req: ok_response(req, peer=("127.0.0.1", 443)))
    with pytest.raises(EgressDenied, match="not public"):
        await http.get("https://api.example.org/")
    await shared.aclose()


async def test_missing_peer_info_fails_closed(cfg) -> None:
    shared, http = make_client(cfg, lambda req: httpx.Response(200, content=b"x"))
    with pytest.raises(EgressDenied, match="cannot verify"):
        await http.get("https://api.example.org/")
    await shared.aclose()


async def test_proxy_mode_skips_peer_check(cfg) -> None:
    shared, http = make_client(cfg, lambda req: httpx.Response(200, stream=Body(b"x")), proxied=True)
    assert (await http.get("https://api.example.org/")).content == b"x"
    await shared.aclose()


async def test_dns_to_private_denied_before_connect(cfg) -> None:
    calls = []
    shared, http = make_client(cfg, lambda req: calls.append(req) or ok_response(req))
    with pytest.raises(EgressDenied, match="non-public"):
        await http.get("https://evil.example.org/")
    assert calls == []
    await shared.aclose()


@pytest.mark.parametrize("location", ["http://127.0.0.1/admin", "http://169.254.169.254/latest",
                                      "https://undeclared.example.com/", "file:///etc/passwd",
                                      "https://evil.example.org/"])
async def test_redirects_rechecked(cfg, location: str) -> None:
    shared, http = make_client(cfg, lambda req: ok_response(req, status=302, headers={"location": location}))
    with pytest.raises(EgressDenied):
        await http.get("https://api.example.org/start")
    await shared.aclose()


async def test_redirect_followed_and_auth_stripped(cfg) -> None:
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        if req.url.host == "api.example.org":
            return ok_response(req, status=301, headers={"location": "https://cdn.example.org/f"})
        return ok_response(req, b"final")
    shared, http = make_client(cfg, handler)
    r = await http.get("https://api.example.org/", headers={"Authorization": "Bearer s3cret"})
    assert r.content == b"final" and r.url == "https://cdn.example.org/f"
    assert "authorization" in seen[0].headers and "authorization" not in seen[1].headers
    await shared.aclose()


async def test_too_many_redirects(cfg) -> None:
    n = []

    def handler(req):
        n.append(1)
        return ok_response(req, status=302, headers={"location": f"/r{len(n)}"})
    shared, http = make_client(cfg, handler)
    with pytest.raises(EgressDenied, match="redirects"):
        await http.get("https://api.example.org/")
    assert len(n) == 6
    await shared.aclose()


async def test_body_cap(cfg) -> None:
    shared, http = make_client(cfg, lambda req: ok_response(req, b"x" * 5000))
    r = await http.get("https://api.example.org/", max_bytes=1000)
    assert r.truncated and len(r.content) == 1000
    await shared.aclose()


async def test_gzip_bomb_capped(cfg) -> None:
    bomb = gzip.compress(b"\0" * 50_000_000)
    shared, http = make_client(cfg, lambda req: ok_response(req, bomb, headers={"content-encoding": "gzip"}))
    r = await http.get("https://api.example.org/", max_bytes=10_000)
    assert r.truncated and len(r.content) == 10_000
    small = gzip.compress(b"hello")
    gz = {"content-encoding": "gzip"}
    shared2, http2 = make_client(cfg, lambda req: ok_response(req, small, headers=gz))
    assert (await http2.get("https://api.example.org/")).content == b"hello"
    await shared.aclose()
    await shared2.aclose()


async def test_global_cap_overrides_module(cfg) -> None:
    cfg2 = dataclasses.replace(cfg, max_body_bytes=2048)
    shared, http = make_client(cfg2, lambda req: ok_response(req, b"y" * 4096))
    r = await http.get("https://api.example.org/", max_bytes=10_000_000)
    assert len(r.content) == 2048 and r.truncated
    await shared.aclose()


async def test_transport_error_becomes_module_error(cfg) -> None:
    def handler(req):
        raise httpx.ConnectError("refused")
    shared, http = make_client(cfg, handler)
    with pytest.raises(ModuleError):
        await http.get("https://api.example.org/")
    await shared.aclose()


async def test_rate_limit_applies(cfg) -> None:
    shared = SharedNet(cfg, transport=httpx.MockTransport(ok_response))
    policy = EgressPolicy.for_module(EgressModule, None)
    http = PolicyHttpClient(shared, policy, 10.0)    # 10 req/s
    loop = asyncio.get_running_loop()
    t0 = loop.time()
    for _ in range(4):
        await http.get("https://api.example.org/")
    assert loop.time() - t0 >= 0.25
    await shared.aclose()


async def test_dns_resolver_rejects_bad_input(cfg) -> None:
    shared = SharedNet(cfg, transport=httpx.MockTransport(ok_response))
    dns = PolicyDnsResolver(shared, "m")
    with pytest.raises(ModuleError):
        await dns.resolve("example.com", "AXFR")
    with pytest.raises(ModuleError):
        await dns.resolve("not a name", "A")
    await shared.aclose()


async def test_dns_resolver_nxdomain_empty(cfg, monkeypatch) -> None:
    import dns.resolver
    shared = SharedNet(cfg, transport=httpx.MockTransport(ok_response))

    async def nx(*a, **kw):
        raise dns.resolver.NXDOMAIN()
    monkeypatch.setattr(shared.resolver, "resolve", nx)
    assert await PolicyDnsResolver(shared, "m").resolve("nope.example.com", "A") == []
    await shared.aclose()


async def test_https_to_http_redirect_refused(cfg) -> None:
    """Review M (redirects): an https request is never downgraded to cleartext, even same host."""
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return ok_response(req, status=302, headers={"location": "http://api.example.org/plain"})
    shared, http = make_client(cfg, handler)
    with pytest.raises(EgressDenied, match="https -> http"):
        await http.get("https://api.example.org/start")
    assert len(seen) == 1
    await shared.aclose()


@pytest.mark.parametrize("status", [307, 308])
async def test_cross_host_redirect_drops_body(cfg, status: int) -> None:
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append((req.url.host, req.method, req.read()))
        if req.url.host == "api.example.org":
            return ok_response(req, status=status, headers={"location": "https://cdn.example.org/f"})
        return ok_response(req, b"final")
    shared, http = make_client(cfg, handler)
    r = await http.post("https://api.example.org/", json={"token": "s3cret"})
    assert r.content == b"final"
    assert b"s3cret" in seen[0][2]
    assert seen[1][0] == "cdn.example.org" and b"s3cret" not in seen[1][2]
    await shared.aclose()


async def test_same_host_307_keeps_body(cfg) -> None:
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req.read())
        if req.url.path == "/a":
            return ok_response(req, status=307, headers={"location": "/b"})
        return ok_response(req, b"done")
    shared, http = make_client(cfg, handler)
    await http.post("https://api.example.org/a", data={"q": "x"})
    assert seen[0] == seen[1] == b"q=x"
    await shared.aclose()


# ------------------------------------------------------------------ error codes (contract C1)
@pytest.mark.parametrize("exc,code,words", [
    (httpx.ConnectError("All connection attempts failed"), "offline", "cannot reach"),
    (httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed"), "error",
     "certificate"),
    (httpx.ConnectTimeout("t"), "timeout", "did not answer"),
    (httpx.ReadTimeout("t"), "timeout", "did not answer"),
    (httpx.ReadError("reset"), "offline", "lost"),
    (httpx.ProxyError("refused"), "offline", "proxy"),
    (httpx.RemoteProtocolError("junk"), "error", "RemoteProtocolError"),
])
async def test_connection_errors_have_a_code(cfg, exc, code, words) -> None:
    def handler(req):
        raise exc
    shared, http = make_client(cfg, handler)
    with pytest.raises(ModuleError, match=words) as e:
        await http.get("https://api.example.org/")
    assert e.value.code == code and "egress" not in str(e.value)
    assert (http.failure is not None) == (code in ("offline", "timeout")) and http.answered == 0
    await shared.aclose()


async def test_failed_name_lookup_is_offline_not_a_refusal(cfg, monkeypatch) -> None:
    async def gai(self, host, port, *a, **kw):
        raise socket.gaierror(-3, "Temporary failure in name resolution")
    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", gai)
    shared, http = make_client(cfg, ok_response)
    with pytest.raises(ModuleError, match="cannot reach api.example.org") as e:
        await http.get("https://api.example.org/")
    assert e.value.code == "offline"
    from osint_os.core.netguard import system_resolve
    with pytest.raises(ModuleError) as e:
        await system_resolve("api.example.org", 443)
    assert e.value.code == "offline"
    await shared.aclose()


async def test_dns_no_answer_is_an_error_no_record_is_not(cfg, monkeypatch) -> None:
    import dns.resolver
    shared = SharedNet(cfg, transport=httpx.MockTransport(ok_response))
    res = PolicyDnsResolver(shared, "m")
    for exc, failed in ((dns.resolver.NoNameservers(), True),
                        (dns.resolver.LifetimeTimeout(timeout=1, errors=[]), True),
                        (OSError(101, "Network is unreachable"), True), (dns.resolver.NoAnswer, False)):
        async def boom(*a, exc=exc, **kw):
            raise exc if not isinstance(exc, type) else dns.resolver.NXDOMAIN()
        monkeypatch.setattr(shared.resolver, "resolve", boom)
        if failed:
            with pytest.raises(ModuleError, match="no name server answered") as e:
                await res.resolve("example.com", "TXT")
            assert e.value.code == "offline"
        else:
            assert await res.resolve("example.com", "TXT") == []
    assert res.answered == 1
    await shared.aclose()


async def test_no_resolver_configured_is_offline(cfg, monkeypatch) -> None:
    import dns.asyncresolver
    import dns.resolver
    real = dns.asyncresolver.Resolver

    def make(*a, configure=True, **kw):
        if configure:
            raise dns.resolver.NoResolverConfiguration("cannot open /etc/resolv.conf")
        return real(configure=False)
    monkeypatch.setattr(dns.asyncresolver, "Resolver", make)
    shared = SharedNet(cfg, transport=httpx.MockTransport(ok_response))
    with pytest.raises(ModuleError) as e:
        await PolicyDnsResolver(shared, "m").resolve("example.com", "A")
    assert e.value.code == "offline"
    await shared.aclose()


@pytest.mark.parametrize("mode,kind", [("tor", "tor"), ("direct", "tor")])
async def test_no_name_server_is_asked_beside_tor(cfg, mode, kind) -> None:
    """Also when only the proxy setting names Tor and the mode still says direct (audit 1.0.1)."""
    shared = SharedNet(dataclasses.replace(cfg, net_mode=mode, proxy_kind=kind, proxy="socks5h://127.0.0.1:9050"))

    async def ask(*_a, **_k):
        raise AssertionError("asked")
    shared.resolver.resolve = ask
    try:
        with pytest.raises(EgressDenied, match="Tor"):
            await PolicyDnsResolver(shared, "infra.dns").resolve("example.com", "A")
    finally:
        await shared.aclose()
