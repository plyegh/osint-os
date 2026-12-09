from __future__ import annotations

from collections.abc import AsyncIterator

import pytest

from osint_os.core.entities import Entity, Finding
from osint_os.core.module import BinResult, Context, EgressDenied, Module
from osint_os.core.testing import FakeContext, collect


class Api(Module):
    name = "infra.fakeapi"
    title = description = "x"
    category = "infra"
    input_types = frozenset({"domain"})
    hosts = ("api.example.org",)
    requires_bins = ("whois",)
    requires_secrets = ("api_key",)

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        r = await ctx.http.get("https://api.example.org/lookup", params={"d": entity.value},
                               headers={"Key": ctx.secret("api_key") or ""})
        ev = await ctx.save_evidence(r.content, url=r.url)
        for ip in r.json()["ips"]:
            yield Entity("ip", ip, attrs={"evidence": [ev.sha256]})
        for rr in await ctx.dns.resolve(entity.value, "MX"):
            yield Entity("domain", rr.split()[-1])
        res = await ctx.run_bin(["whois", "--", entity.value])
        yield Entity("keyword", res.stdout.decode())


async def test_fake_context_roundtrip() -> None:
    ent = Entity("domain", "example.com")
    ctx = FakeContext(Api, entity=ent, secrets={"api_key": "k"},
                      http={"https://api.example.org/lookup?d=example.com":
                            (200, {}, b'{"ips": ["1.1.1.1"]}')},
                      dns={("example.com", "MX"): ["10 mx.example.com."]},
                      bins={"whois": BinResult(0, b"registrar X", b"")})
    out = await collect(Api(), ctx, ent)
    assert [f.id for f in out] == ["ip:1.1.1.1", "domain:mx.example.com", "keyword:registrar X"]
    assert ctx.http.calls[0].headers == {"Key": "k"} and len(ctx.evidence) == 1
    assert ctx.bin_calls == [["whois", "--", "example.com"]]


async def test_fake_http_enforces_policy() -> None:
    ctx = FakeContext(Api, entity=Entity("domain", "example.com"),
                      http={"https://api.example.org/r": (302, {"Location": "http://127.0.0.1/"}, b"")})
    with pytest.raises(EgressDenied):
        await ctx.http.get("https://example.com/")          # target not allowed for passive
    with pytest.raises(EgressDenied):
        await ctx.http.get("https://api.example.org/r")     # redirect to loopback
    with pytest.raises(PermissionError):
        ctx.secret("other")
    with pytest.raises(PermissionError):
        await ctx.run_bin(["curl", "x"])
