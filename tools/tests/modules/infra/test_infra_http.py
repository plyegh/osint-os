"""Offline tests: HTTP-based passive infra modules (crt.sh, Cert Spotter, RDAP, Wayback, urlscan, OTX)."""

from __future__ import annotations

import json

import pytest
from conftest import FakeContext, fixture_bytes, resp, run_module

from osint_os.core.entities import Entity
from osint_os.core.module import ModuleError
from osint_os.modules.infra.certspotter import CertSpotter
from osint_os.modules.infra.crtsh import CrtSh, salvage_array
from osint_os.modules.infra.otx_pdns import OtxPassiveDns
from osint_os.modules.infra.rdap import Rdap
from osint_os.modules.infra.urlscan import Urlscan
from osint_os.modules.infra.wayback import Wayback

DOM = Entity("domain", "example.com")
CRT_PARAMS = {"q": "%.example.com", "output": "json", "deduplicate": "Y"}


# ------------------------------------------------------------------ crt.sh
def test_salvage_array():
    assert salvage_array(b'[{"a":1},{"b":2}]', 10) == ([{"a": 1}, {"b": 2}], True)
    assert salvage_array(b'[{"a":1},{"b":2', 10) == ([{"a": 1}], False)
    assert salvage_array(b"<html>502</html>", 10) == ([], False)
    assert salvage_array(b"[" + b"[" * 5000, 10)[1] is False  # deep nesting does not crash
    assert salvage_array(b"[1,2,3]", 2) == ([1, 2], False)


async def test_crtsh_parses_and_filters():
    ctx = FakeContext(CrtSh)
    ctx.http.add("https://crt.sh/", resp(fixture_bytes("crtsh_example.json")), params=CRT_PARAMS)
    r = await run_module(CrtSh, ctx, DOM)
    assert r.values("domain") == {"example.com", "www.example.com", "mail.example.com"}
    assert r.get("domain", "example.com").attrs["wildcard_cert"] is True
    assert r.values("certificate") == {"crt.sh:15379285117", "crt.sh:12337892544", "crt.sh:99"}
    assert ("domain:www.example.com", "domain:example.com") in r.rels("subdomain_of")
    assert ("certificate:crt.sh:99", "domain:mail.example.com") in r.rels("issued_for")
    assert not any("evil" in v or "@" in v for v in r.values("domain"))
    assert len(r.evidence) == 1
    ev = r.evidence[0].sha256
    assert all(e.attrs.get("evidence") == ev for e in r.entities)


async def test_crtsh_truncated_response_is_salvaged():
    ctx = FakeContext(CrtSh, settings={"modules": {"infra.crtsh": {"max_bytes": 100_000}}})
    one = {"id": 1, "name_value": "a.example.com", "issuer_name": "X", "not_before": "2024-01-01"}
    body = json.dumps([one] * 3000).encode()
    assert len(body) > 100_000
    ctx.http.add("https://crt.sh/", resp(body), params=CRT_PARAMS)
    r = await run_module(CrtSh, ctx, DOM)
    assert "a.example.com" in r.values("domain")
    assert any("too large" in log.message for log in r.logs)


async def test_crtsh_errors():
    ctx = FakeContext(CrtSh)
    ctx.http.add("https://crt.sh/", resp("<html>Bad gateway</html>", status=502), params=CRT_PARAMS)
    with pytest.raises(ModuleError, match="502"):
        await run_module(CrtSh, ctx, DOM)
    ctx = FakeContext(CrtSh)
    ctx.http.add("https://crt.sh/", resp("<html>overloaded</html>"), params=CRT_PARAMS)
    with pytest.raises(ModuleError, match="not a JSON array"):
        await run_module(CrtSh, ctx, DOM)
    ctx = FakeContext(CrtSh)
    ctx.http.add("https://crt.sh/", resp([]), params=CRT_PARAMS)
    assert not (await run_module(CrtSh, ctx, DOM)).entities


# ------------------------------------------------------------------ Cert Spotter
CS = (
    "https://api.certspotter.com/v1/issuances?domain=example.com&include_subdomains=true"
    "&expand=dns_names&expand=issuer"
)
SHA_A, SHA_B = "a" * 64, "b" * 64


async def test_certspotter_pagination_and_key():
    ctx = FakeContext(CertSpotter, secrets={"certspotter_api_key": "k123"})
    page1 = [
        {
            "id": "100",
            "cert_sha256": SHA_A,
            "dns_names": ["example.com", "www.example.com", "other.net"],
            "issuer": {"name": "C=US, O=Let's Encrypt, CN=R3"},
            "not_before": "2024-01-01T00:00:00Z",
            "not_after": "2024-04-01T00:00:00Z",
            "revoked": False,
        },
        {"id": "101", "cert_sha256": "nothex", "dns_names": ["api.example.com"]},
    ]
    page2 = [{"id": "102", "cert_sha256": SHA_B, "dns_names": ["*.dev.example.com", 42, None]}, "junk"]
    ctx.http.add(CS, resp(page1))
    ctx.http.add(CS + "&after=101", resp(page2))
    ctx.http.add(CS + "&after=102", resp([]))
    r = await run_module(CertSpotter, ctx, DOM)
    assert r.values("domain") == {"example.com", "www.example.com", "api.example.com", "dev.example.com"}
    assert r.values("certificate") == {f"sha256:{SHA_A}", f"sha256:{SHA_B}"}
    assert ("certificate:sha256:" + SHA_A, "domain:www.example.com") in r.rels("issued_for")
    assert ctx.secret_requests == ["certspotter_api_key"]


async def test_certspotter_rate_limit_first_page_raises_later_page_warns():
    ctx = FakeContext(CertSpotter)
    ctx.http.add(CS, resp({"code": "rate_limited"}, status=429))
    with pytest.raises(ModuleError, match="rate limited"):
        await run_module(CertSpotter, ctx, DOM)
    ctx = FakeContext(CertSpotter)
    ctx.http.add(
        CS,
        resp(
            [
                {"id": "5", "cert_sha256": SHA_A, "dns_names": ["a.example.com"]},
                {"id": "6", "cert_sha256": SHA_B, "dns_names": ["b.example.com"]},
            ]
        ),
    )
    ctx.http.add(CS + "&after=6", resp({}, status=429))
    r = await run_module(CertSpotter, ctx, DOM)
    assert {"a.example.com", "b.example.com"} <= r.values("domain")
    assert any("stopped paging" in log.message for log in r.logs)


async def test_certspotter_wrong_shape():
    ctx = FakeContext(CertSpotter)
    ctx.http.add(CS, resp({"not": "a list"}))
    with pytest.raises(ModuleError, match="shape"):
        await run_module(CertSpotter, ctx, DOM)


# ------------------------------------------------------------------ RDAP
async def test_rdap_domain_via_redirect():
    ctx = FakeContext(Rdap)
    ctx.http.add(
        "https://rdap.org/domain/example.com",
        resp(
            fixture_bytes("rdap_domain_example.json"),
            final_url="https://rdap.verisign.com/com/v1/domain/example.com",
        ),
    )
    r = await run_module(Rdap, ctx, DOM)
    orgs = r.values("organization")
    assert "Example Holdings Ltd" in orgs and "RESERVED-Internet Assigned Numbers Authority" in orgs
    assert not any("REDACTED" in o for o in orgs)
    assert r.values("email") == {"abuse@iana.org"}
    assert {"a.iana-servers.net", "b.iana-servers.net"} <= r.values("domain")
    info = r.get("domain", "example.com").attrs["rdap"]
    assert info["registrar_iana_id"] == "376" and info["dnssec"] is True
    assert info["events"]["registration"] == "1995-08-14T04:00:00Z"
    assert info["server"].startswith("https://rdap.verisign.com/")
    roles = {r_.attrs["role"] for r_ in r.relations if r_.kind == "registered_by"}
    assert {"registrar", "registrant", "abuse"} <= roles


async def test_rdap_ip():
    ctx = FakeContext(Rdap)
    ctx.http.add(
        "https://rdap.org/ip/93.184.215.14",
        resp(
            fixture_bytes("rdap_ip_example.json"), final_url="https://rdap.arin.net/registry/ip/93.184.215.14"
        ),
    )
    r = await run_module(Rdap, ctx, Entity("ip", "93.184.215.14"))
    assert r.values("netblock") == {"93.184.208.0/21"}
    assert r.values("organization") == {"Edgecast Inc."}  # 'NOC' contact is not an org
    assert r.values("email") == {"noc@edgecast.com"}
    assert ("netblock:93.184.208.0/21", "organization:Edgecast Inc.") in r.rels("registered_by")
    assert r.get("netblock", "93.184.208.0/21").attrs["rdap"]["name"] == "EDGECAST-NETBLK-03"


async def test_rdap_undeclared_registry_redirect_is_refused():
    ctx = FakeContext(Rdap)
    ctx.http.add(
        "https://rdap.org/domain/example.zz",
        resp({}, final_url="https://rdap.evil.example/domain/example.zz"),
    )
    with pytest.raises(ModuleError, match="allowlist"):
        await run_module(Rdap, ctx, Entity("domain", "example.zz"))


async def test_rdap_404_and_garbage():
    ctx = FakeContext(Rdap)
    ctx.http.add("https://rdap.org/domain/nx.example", resp({"errorCode": 404}, status=404))
    assert not (await run_module(Rdap, ctx, Entity("domain", "nx.example"))).findings
    ctx = FakeContext(Rdap)
    ctx.http.add("https://rdap.org/autnum/15133", resp([1, 2, 3]))
    with pytest.raises(ModuleError):
        await run_module(Rdap, ctx, Entity("asn", "AS15133"))


# ------------------------------------------------------------------ Wayback
WB_PARAMS = {
    "url": "example.com",
    "matchType": "domain",
    "output": "json",
    "fl": "original,timestamp,mimetype,statuscode",
    "collapse": "urlkey",
    "limit": "500",
}


async def test_wayback():
    ctx = FakeContext(Wayback)
    rows = [
        ["original", "timestamp", "mimetype", "statuscode"],
        ["http://example.com:80/", "20020120142510", "text/html", "200"],
        ["https://dev.example.com/login?next=/", "20190101000000", "text/html", "302"],
        ["https://evil.net/", "20190101000000", "text/html", "200"],
        ["javascript:alert(1)", "20190101000000", "text/html", "200"],
        ["https://example.com/x", "notatimestamp", "text/html", "200"],
        ["short-row"],
        {"a": 1},
    ]
    ctx.http.add("https://web.archive.org/cdx/search/cdx", resp(rows), params=WB_PARAMS)
    r = await run_module(Wayback, ctx, DOM)
    urls = r.values("url")
    assert "http://example.com:80/" in urls
    assert "https://web.archive.org/web/20190101000000/https://dev.example.com/login?next=/" in urls
    assert not any("evil" in u.split("/web/")[0] or "javascript" in u for u in urls)
    assert ("domain:dev.example.com", "domain:example.com") in r.rels("subdomain_of")
    assert len(r.rels("archived_as")) == 2


async def test_wayback_bad_header():
    ctx = FakeContext(Wayback)
    ctx.http.add("https://web.archive.org/cdx/search/cdx", resp([["urlkey", "x"]]), params=WB_PARAMS)
    with pytest.raises(ModuleError, match="header"):
        await run_module(Wayback, ctx, DOM)


# ------------------------------------------------------------------ urlscan
async def test_urlscan():
    ctx = FakeContext(Urlscan, secrets={"urlscan_api_key": "secret"})
    body = {
        "total": 3,
        "has_more": False,
        "results": [
            {
                "_id": "0e3c1f6a-1111-4a2b-9c3d-123456789abc",
                "task": {
                    "time": "2024-05-01T10:00:00.000Z",
                    "url": "https://www.example.com/",
                    "visibility": "public",
                },
                "page": {
                    "url": "https://www.example.com/",
                    "domain": "www.example.com",
                    "ip": "93.184.215.14",
                    "asn": "AS15133",
                    "asnname": "EDGECAST, US",
                    "country": "US",
                    "server": "ECAcc (nyd/D184)",
                    "status": "200",
                    "title": "Example Domain",
                },
            },
            {
                "_id": "../../etc",
                "task": {},
                "page": {"url": "https://unrelated.org/", "domain": "unrelated.org"},
            },
            {"page": "not-a-dict"},
            7,
        ],
    }
    ctx.http.add(
        "https://urlscan.io/api/v1/search/", resp(body), params={"q": "domain:example.com", "size": "100"}
    )
    r = await run_module(Urlscan, ctx, DOM)
    assert r.values("url") == {"https://www.example.com/"}
    assert r.get("url", "https://www.example.com/").attrs["urlscan_report"].endswith("123456789abc/")
    assert ("domain:www.example.com", "ip:93.184.215.14") in r.rels("resolves_to")
    assert ("ip:93.184.215.14", "asn:AS15133") in r.rels("belongs_to")
    assert "ECAcc" in r.values("technology")
    assert "unrelated.org" not in r.values("domain")
    assert all("secret" not in json.dumps(e.attrs) for e in r.entities)


async def test_urlscan_shape():
    ctx = FakeContext(Urlscan)
    ctx.http.add(
        "https://urlscan.io/api/v1/search/",
        resp({"message": "x"}),
        params={"q": "domain:example.com", "size": "100"},
    )
    with pytest.raises(ModuleError):
        await run_module(Urlscan, ctx, DOM)


# ------------------------------------------------------------------ OTX
async def test_otx_domain():
    ctx = FakeContext(OtxPassiveDns, secrets={"otx_api_key": "k"})
    body = {
        "count": 4,
        "passive_dns": [
            {
                "address": "93.184.215.14",
                "first": "2023-01-01T00:00:00",
                "last": "2024-06-01T00:00:00",
                "hostname": "www.example.com",
                "record_type": "A",
                "asn": "AS15133 edgecast",
            },
            {"address": "example.edgesuite.net", "hostname": "cdn.example.com", "record_type": "CNAME"},
            {"address": "1.2.3.4", "hostname": "notexample.com", "record_type": "A"},
            {"address": "NXDOMAIN", "hostname": "x.example.com", "record_type": "A"},
            {"address": "v=spf1", "hostname": "example.com", "record_type": "TXT"},
            None,
        ],
    }
    ctx.http.add("https://otx.alienvault.com/api/v1/indicators/domain/example.com/passive_dns", resp(body))
    r = await run_module(OtxPassiveDns, ctx, DOM)
    assert ("domain:www.example.com", "ip:93.184.215.14") in r.rels("resolves_to")
    assert ("domain:cdn.example.com", "domain:example.edgesuite.net") in r.rels("links_to")
    assert "notexample.com" not in r.values("domain")
    assert r.get("asn", "AS15133").attrs["name"] == "edgecast"


async def test_otx_ipv6_path():
    ctx = FakeContext(OtxPassiveDns, secrets={"otx_api_key": "k"})
    ctx.http.add(
        "https://otx.alienvault.com/api/v1/indicators/IPv6/2001:4860::1/passive_dns",
        resp({"passive_dns": []}),
    )
    r = await run_module(OtxPassiveDns, ctx, Entity("ip", "2001:4860::1"))
    assert len(r.evidence) == 1 and not r.entities
