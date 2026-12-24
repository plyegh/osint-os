"""Offline tests: infra.dns, infra.asn, infra.ptr (ctx.dns only)."""

from __future__ import annotations

from conftest import FakeContext, run_module

from osint_os.core.entities import Entity
from osint_os.modules.infra._common import parse_dmarc, parse_spf, txt_join
from osint_os.modules.infra.asn import CymruAsn, origin_name
from osint_os.modules.infra.dns import DnsRecords
from osint_os.modules.infra.ptr import ReverseDns


def test_txt_join_and_spf_dmarc_parsing():
    assert txt_join('"v=spf1 include:_spf.google.com " "~all"') == "v=spf1 include:_spf.google.com ~all"
    assert txt_join(r'"a\"b\059c"') == 'a"b;c'
    spf = parse_spf(
        "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 a mx:mail.example.com include:x.net "
        "redirect=_spf.example.com -all"
    )
    assert spf["ip4"] == ["192.0.2.0/24"] and spf["ip6"] == ["2001:db8::/32"]
    assert spf["include"] == ["x.net"] and spf["redirect"] == "_spf.example.com" and spf["all"] == "-"
    assert spf["mx"] == ["mail.example.com"]
    assert parse_spf("google-site-verification=abc") is None
    d = parse_dmarc("v=DMARC1; p=reject; rua=mailto:a@example.com!10m,mailto:b@x.org; pct=100")
    assert d["p"] == "reject" and d["rua"] == ["mailto:a@example.com!10m", "mailto:b@x.org"]
    assert parse_dmarc("v=spf1 -all") is None


async def test_dns_module_full():
    ctx = FakeContext(DnsRecords)
    dns = ctx.dns
    dns.add("example.com", "A", ["93.184.215.14", "not-an-ip"])
    dns.add("example.com", "AAAA", ["2606:2800:21f:cb07:6820:80da:af6b:8b2c"])
    dns.add("example.com", "MX", ["10 aspmx.l.google.com.", "garbage", "0 ."])
    dns.add("example.com", "NS", ["a.iana-servers.net.", "b.iana-servers.net."])
    dns.add("example.com", "SOA", ["ns.icann.org. noc\\.dns.icann.org. 2024081457 7200 3600 1209600 3600"])
    dns.add(
        "example.com",
        "TXT",
        [
            '"v=spf1 include:_spf.google.com ip4:198.51.100.0/24 -all"',
            '"google-site-verification=abcdef"',
            '"MS=ms12345678"',
        ],
    )
    dns.add("_dmarc.example.com", "TXT", ['"v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"'])
    dns.add("example.com", "CAA", ['0 issue "letsencrypt.org"'])
    ent = Entity("domain", "example.com")
    r = await run_module(DnsRecords, ctx, ent)
    assert r.values("ip") == {"93.184.215.14", "2606:2800:21f:cb07:6820:80da:af6b:8b2c"}
    assert ("domain:example.com", "domain:aspmx.l.google.com") in r.rels("mail_handled_by")
    assert len(r.rels("name_server")) == 2
    assert "noc.dns@icann.org" in r.values("email")
    assert "dmarc@example.com" in r.values("email")
    assert "_spf.google.com" in r.values("domain") and "198.51.100.0/24" in r.values("netblock")
    assert {"Google Workspace", "Google Search Console", "Microsoft 365"} <= r.values("technology")
    info = r.get("domain", "example.com").attrs["dns"]
    assert info["null_mx"] is True
    assert info["spf"]["all"] == "-" and info["dmarc"]["p"] == "quarantine"
    assert info["caa"] == ['0 issue "letsencrypt.org"']


async def test_dns_module_empty_and_hostile():
    ctx = FakeContext(DnsRecords)
    ctx.dns.add("example.org", "TXT", ['"' + "A" * 100_000 + '"', '"v=spf1"', '"v=spf1 -all"'])
    ctx.dns.add("example.org", "NS", ["", "-evil.", "x" * 300])
    r = await run_module(DnsRecords, ctx, Entity("domain", "example.org"))
    info = r.get("domain", "example.org").attrs["dns"]
    assert info["spf_error"].startswith("multiple")
    assert info["dmarc"] == {"present": False}
    assert all(len(t) <= 4001 for t in info["txt"])
    assert not r.rels("name_server")


def test_origin_names():
    assert origin_name("192.0.2.1") == "1.2.0.192.origin.asn.cymru.com"
    assert origin_name("::ffff:192.0.2.1") == "1.2.0.192.origin.asn.cymru.com"
    v6 = origin_name("2001:db8::1")
    assert v6.endswith(".origin6.asn.cymru.com") and v6.startswith("1.0.0.0.")
    assert v6.count(".") == 32 + 3


async def test_asn_module():
    ctx = FakeContext(CymruAsn)
    ctx.dns.add(
        "34.216.184.93.origin.asn.cymru.com",
        "TXT",
        ['"15133 | 93.184.216.0/24 | EU | ripencc | 2008-06-02"', '"broken"'],
    )
    ctx.dns.add("AS15133.asn.cymru.com", "TXT", ['"15133 | US | arin | 2007-03-19 | EDGECAST, US"'])
    r = await run_module(CymruAsn, ctx, Entity("ip", "93.184.216.34"))
    assert r.values("netblock") == {"93.184.216.0/24"}
    asn = r.get("asn", "AS15133")
    assert asn.attrs["name"] == "EDGECAST, US" and asn.attrs["registry"] == "arin"
    assert ("ip:93.184.216.34", "netblock:93.184.216.0/24") in r.rels("belongs_to")
    assert ("netblock:93.184.216.0/24", "asn:AS15133") in r.rels("belongs_to")


async def test_asn_skips_private_ip():
    ctx = FakeContext(CymruAsn)
    r = await run_module(CymruAsn, ctx, Entity("ip", "10.1.2.3"))
    assert not r.entities and [x.code for x in r.logs] == ["private_not_sent"] and not ctx.dns.calls


async def test_ptr_fcrdns():
    ctx = FakeContext(ReverseDns)
    ctx.dns.add("34.216.184.93.in-addr.arpa", "PTR", ["host.example.net.", "spoof.example.org.", "!!"])
    ctx.dns.add("host.example.net", "A", ["93.184.216.34"])
    ctx.dns.add("spoof.example.org", "A", ["198.51.100.7"])
    r = await run_module(ReverseDns, ctx, Entity("ip", "93.184.216.34"))
    assert r.get("domain", "host.example.net").attrs["fcrdns"] is True
    assert r.get("domain", "spoof.example.org").attrs["fcrdns"] is False
    assert len(r.rels("resolves_to")) == 2
