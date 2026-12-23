from __future__ import annotations

import asyncio
import ipaddress
import socket

import pytest

from osint_os.core.egress import EgressPolicy, is_public_ip, parse_ip_literal
from osint_os.core.entities import Entity
from osint_os.core.module import EgressDenied

from .dummies import DirectModule, EgressModule, GoodModule


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254",
                                "100.64.0.1", "0.0.0.0", "224.0.0.1", "239.1.1.1", "255.255.255.255",
                                "::1", "fe80::1", "fc00::1", "ff02::1", "::ffff:127.0.0.1",
                                "64:ff9b::a00:1", "2002:a00:1::1", "198.18.0.1", "240.0.0.1"])
def test_non_public(ip: str) -> None:
    assert not is_public_ip(ipaddress.ip_address(ip))


@pytest.mark.parametrize("ip", ["8.8.8.8", "93.184.215.14", "2606:4700::1111", "64:ff9b::808:808"])
def test_public(ip: str) -> None:
    assert is_public_ip(ipaddress.ip_address(ip))


def test_legacy_ip_literals() -> None:
    assert str(parse_ip_literal("2130706433")) == "127.0.0.1"
    assert str(parse_ip_literal("0x7f.1")) == "127.0.0.1"
    assert parse_ip_literal("example.com") is None


def pol(module=EgressModule, entity=None, **kw) -> EgressPolicy:
    return EgressPolicy.for_module(module, entity, **kw)


@pytest.mark.parametrize("url", [
    "http://127.0.0.1/", "http://[::1]/", "http://169.254.169.254/latest/meta-data/",
    "http://10.0.0.1/", "http://2130706433/", "http://0x7f.1/", "http://localhost/",
    "http://foo.localhost/", "http://printer.local/", "http://intranet/", "http://db.internal/",
    "file:///etc/passwd", "gopher://api.example.org/", "https://user:pw@api.example.org/",
])
def test_ssrf_static_denied(url: str) -> None:
    with pytest.raises(EgressDenied):
        pol().check_url(url)


def test_allowlist() -> None:
    p = pol()
    assert p.check_url("https://api.example.org/v1?q=1").host == "api.example.org"
    assert p.check_url("https://API.Example.org./x").host  # case/trailing dot tolerant
    for bad in ("https://evil.example.net/", "https://sub.api.example.org/", "https://example.org/"):
        with pytest.raises(EgressDenied, match="not declared"):
            p.check_url(bad)
    with pytest.raises(EgressDenied, match="port"):
        p.check_url("https://api.example.org:8443/")


def test_wildcard_hosts() -> None:
    p = EgressPolicy(module="m", hosts=frozenset({"*.example.org"}))
    assert p.host_allowed("a.example.org") and p.host_allowed("b.a.example.org")
    assert not p.host_allowed("example.org.evil.com") and not p.host_allowed("evil-example.org")


def test_target_only_for_direct() -> None:
    ent = Entity("domain", "target.com")
    with pytest.raises(EgressDenied):
        pol(GoodModule, ent).check_url("https://target.com/")
    p = pol(DirectModule, ent)
    assert p.check_url("https://target.com/").host == "target.com"
    assert p.check_url("https://www.target.com/").host == "www.target.com"
    with pytest.raises(EgressDenied):
        p.check_url("https://nottarget.com/")


def test_target_url_port_and_ip() -> None:
    p = pol(DirectModule, Entity("url", "http://target.com:8080/x"))
    assert p.check_url("http://target.com:8080/y").port == 8080
    p = pol(DirectModule, Entity("ip", "93.184.215.14"))
    assert p.check_url("http://93.184.215.14/").host == "93.184.215.14"
    p = pol(DirectModule, Entity("ip", "10.0.0.5"))
    with pytest.raises(EgressDenied):
        p.check_url("http://10.0.0.5/")


def _fake_gai(answers: dict[str, list[str]]):
    async def gai(self, host, port, *a, **kw):
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "",
                 (ip, port)) for ip in answers[host]]
    return gai


async def test_dns_resolution_check(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo",
                        _fake_gai({"good.example.org": ["93.184.215.14"],
                                   "rebind.example.org": ["93.184.215.14", "10.0.0.1"],
                                   "v6.example.org": ["::1"]}))
    p = pol()
    await p.check_resolved("good.example.org", 443)
    for host in ("rebind.example.org", "v6.example.org"):
        with pytest.raises(EgressDenied, match="non-public"):
            await p.check_resolved(host, 443)


async def test_proxied_skips_dns_and_peer() -> None:
    p = pol(proxied=True)
    await p.check_resolved("does-not-resolve.invalid", 443)   # no DNS leak behind a proxy
    p.check_peer(None)
    with pytest.raises(EgressDenied):           # but static checks still apply
        p.check_url("http://127.0.0.1/")


def test_peer_check() -> None:
    p = pol()
    p.check_peer(("93.184.215.14", 443))
    for bad in (("127.0.0.1", 443), ("10.0.0.1", 80), None, (), ("garbage", 1), ("fe80::1%eth0", 443, 0, 0)):
        with pytest.raises(EgressDenied):
            p.check_peer(bad)


def test_direct_module_may_reach_an_international_target() -> None:
    from osint_os.core.egress import EgressPolicy
    from osint_os.core.entities import Entity

    from . import dummies
    policy = EgressPolicy.for_module(dummies.DirectModule, Entity("url", "https://münchen.de/a"))
    assert policy.target == "xn--mnchen-3ya.de"
    policy.check_url("https://münchen.de/b")
    policy.check_url("https://www.xn--mnchen-3ya.de/b")
