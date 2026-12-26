"""Offline tests: v0.2.0 P1 infra modules.

crtsh_cert (+ _x509), hashlookup, gleif, org_registry_links, shodan_host, dnsrecon, waymore.

FIXTURE PROVENANCE — all fixtures are SYNTHETIC (no recorded third-party data):
* certificates: generated locally with ``openssl req``/``openssl x509`` (OpenSSL 3.0.13,
  P-256, throw-away keys discarded) -> faithful DER/PEM, fake names;
* hashlookup: shape of the documented examples in the hashlookup-server README
  (``/lookup/sha1/FFFFFDAC...``) plus the ``parents`` / ``hashlookup:trust`` keys that
  ``bin/server.py`` adds;
* GLEIF: hand-written JSON:API document following the GLEIF API v1 ``lei-records`` schema;
  LEIs and names are invented;
* Shodan: hand-written ``/shodan/host/<ip>`` record (documented field names);
* dnsrecon: produced the way dnsrecon 1.6.3 ``write_json`` does it (``json.dumps(sort_keys=True,
  indent=4)``, ScanInfo first, record dicts as built by ``general_enum``/``brute_srv``);
* waymore: links one per line, as waymore 6.1 ``processURLOutput`` writes them to a non-TTY stdout.
"""

from __future__ import annotations

import base64
import json

import pytest
from conftest import FakeContext, resp, run_module

from osint_os.core.entities import Entity
from osint_os.core.module import BinResult, ModuleError
from osint_os.modules.infra import MODULES
from osint_os.modules.infra._x509 import CertParseError, _time, parse_cert, parse_der, pem_to_der
from osint_os.modules.infra.crtsh_cert import CrtShCertificate, parse_identifier
from osint_os.modules.infra.dnsrecon import DnsRecon, parse_records
from osint_os.modules.infra.gleif import Gleif, OrgRegistryLinks
from osint_os.modules.infra.hashlookup import Hashlookup
from osint_os.modules.infra.shodan_host import ShodanHost
from osint_os.modules.infra.waymore import Waymore, parse_links

DOM = Entity("domain", "example.com")

# --------------------------------------------------------------------------- certificates
LEAF_PEM = b"""-----BEGIN CERTIFICATE-----
MIICKTCCAdCgAwIBAgIIASNFZ4mrze8wCgYIKoZIzj0EAwIwRzELMAkGA1UEBhMC
VVMxGjAYBgNVBAoMEVN5bnRoZXRpYyBUZXN0IENBMRwwGgYDVQQDDBNTeW50aGV0
aWMgVGVzdCBSb290MB4XDTI2MTIyMjAyMDk0M1oXDTI4MDEyMzAyMDk0M1owPTEL
MAkGA1UEBhMCVVMxFDASBgNVBAoMC0V4YW1wbGUgT3JnMRgwFgYDVQQDDA93d3cu
ZXhhbXBsZS5jb20wWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAShCeYcDJezhqvP
F73n4PiUoLFLfyhhHUt1LmEhzv0+5VkzTVUk21AJ55z7WTw8jLxrAZrKLmV9L7KO
Bp+KTYXMo4GvMIGsMF8GA1UdEQRYMFaCD3d3dy5leGFtcGxlLmNvbYINKi5leGFt
cGxlLmNvbYILZXhhbXBsZS5jb22HBF241w6BFmhvc3RtYXN0ZXJAZXhhbXBsZS5j
b22CCWV2aWwuLmJhZDAJBgNVHRMEAjAAMB0GA1UdDgQWBBR9PcrwJ+pmqkJoh10E
EIzQ+KW5iDAfBgNVHSMEGDAWgBRsxToTJSwaGqVewIBPmh16R0vOeDAKBggqhkjO
PQQDAgNHADBEAiB1zeIKlI2p5FSQzNkaikWdGNCA09zSVFrSwzLY3BFCsQIgL6//
pHGPDXzpTAi52P3P6oo4u0Rr0cI/7+jLpELfRTc=
-----END CERTIFICATE-----
"""
LEAF_SHA256 = "f688d6caf1c359f442f1b47e22d26dbb7c9e13f55fbaf0c4cded4cda4fa1cf28"
CA_PEM = b"""-----BEGIN CERTIFICATE-----
MIIBzzCCAXagAwIBAgIBATAKBggqhkjOPQQDAjBHMQswCQYDVQQGEwJVUzEaMBgG
A1UECgwRU3ludGhldGljIFRlc3QgQ0ExHDAaBgNVBAMME1N5bnRoZXRpYyBUZXN0
IFJvb3QwHhcNMjYxMjIyMDIwOTQzWhcNMzYxMjE5MDIwOTQzWjBHMQswCQYDVQQG
EwJVUzEaMBgGA1UECgwRU3ludGhldGljIFRlc3QgQ0ExHDAaBgNVBAMME1N5bnRo
ZXRpYyBUZXN0IFJvb3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQ28gQuc24d
BmrLnuHQQ9ey59IT/4oFaCRDVN0juc1K+HgLvDOMIfN87lYhyJ6AXdeadHJix+KY
b018Y+VlNfnJo1MwUTAdBgNVHQ4EFgQUbMU6EyUsGhqlXsCAT5odekdLzngwHwYD
VR0jBBgwFoAUbMU6EyUsGhqlXsCAT5odekdLzngwDwYDVR0TAQH/BAUwAwEB/zAK
BggqhkjOPQQDAgNHADBEAiBcqAF28OOlx1l4NCtciikmWIhn/cyQM+4sJzWnC4CN
aQIgK8nPuGxyWMQ9Twlq2OANngDY616RdF9wOTWOqNimX2w=
-----END CERTIFICATE-----
"""
CA_SHA256 = "c6de6b9e2d28db99485f2b8cd31ca017653cbb8d11d26ef0787f0a42be99b892"


def test_x509_parses_leaf():
    c = parse_cert(LEAF_PEM)
    assert c.sha256 == LEAF_SHA256
    assert c.serial == "0123456789abcdef"
    assert c.subject == {"C": ["US"], "O": ["Example Org"], "CN": ["www.example.com"]}
    assert c.issuer["O"] == ["Synthetic Test CA"]
    assert c.not_before == "2026-12-22T02:09:43Z" and c.not_after == "2028-01-23T02:09:43Z"
    assert c.dns_names == ["www.example.com", "*.example.com", "example.com", "evil..bad"]
    assert c.ip_addresses == ["93.184.215.14"] and c.emails == ["hostmaster@example.com"]
    assert c.self_issued is False and c.is_ca is False
    assert c.dn("subject") == "CN=www.example.com, O=Example Org, C=US"


def test_x509_parses_ca_with_critical_extension():
    c = parse_cert(CA_PEM)
    assert c.sha256 == CA_SHA256 and c.self_issued is True and c.is_ca is True
    assert c.dns_names == []


def test_x509_time_formats():
    assert _time(0x17, b"491231235959Z") == "2049-12-31T23:59:59Z"
    assert _time(0x17, b"500101000000Z") == "1950-01-01T00:00:00Z"
    assert _time(0x18, b"20501231235959Z") == "2050-12-31T23:59:59Z"
    assert _time(0x18, b"2050") is None and _time(0x17, b"\xff" * 13) is None


@pytest.mark.parametrize(
    "blob",
    [
        b"",
        b"\x30",
        b"\x30\x84\xff\xff\xff\xff",  # length beyond buffer
        b"\x30\x80\x00\x00",  # indefinite length
        b"\x30\x03\x02\x01\x00",  # not a certificate
        b"\x1f\x81\x01\x00",  # multi-byte tag
        b"\x30" + b"\x82\x10\x00" + b"\x30" * 4096,  # garbage nesting
        b"\x30\x82\xff\xff" + b"\x00" * 70000,  # oversized
        b"<html>crt.sh is overloaded</html>",
        b"-----BEGIN CERTIFICATE-----\n!!!notbase64!!!\n-----END CERTIFICATE-----",
    ],
)
def test_x509_rejects_garbage(blob):
    with pytest.raises(CertParseError):
        parse_cert(blob)


def test_x509_truncated_and_bitflipped_real_cert_never_crash():
    der = pem_to_der(LEAF_PEM)
    for cut in range(0, len(der), 7):
        with pytest.raises(CertParseError):
            parse_der(der[:cut])
    for i in range(0, len(der), 3):
        mutated = bytearray(der)
        mutated[i] ^= 0xFF
        try:
            parse_der(bytes(mutated))
        except CertParseError:
            pass


def test_certificate_identifier_forms():
    assert parse_identifier(f"sha256:{LEAF_SHA256}") == ("sha256", LEAF_SHA256)
    colon = ":".join(LEAF_SHA256[i : i + 2] for i in range(0, 64, 2)).upper()
    assert parse_identifier(colon) == ("sha256", LEAF_SHA256)
    assert parse_identifier("crt.sh:12345") == ("id", "12345")
    assert parse_identifier("CN=foo") is None and parse_identifier("sha256:abc") is None


async def test_crtsh_cert_by_fingerprint():
    ent = Entity("certificate", f"sha256:{LEAF_SHA256}")
    ctx = FakeContext(CrtShCertificate)
    ctx.http.add(
        "https://crt.sh/",
        resp(LEAF_PEM, headers={"content-type": "application/pkix-cert"}),
        params={"d": LEAF_SHA256},
    )
    r = await run_module(CrtShCertificate, ctx, ent)
    c = r.get("certificate", ent.value)
    assert c.attrs["issuer"].startswith("CN=Synthetic Test Root") and c.attrs["serial"] == "0123456789abcdef"
    assert c.attrs["not_after"] == "2028-01-23T02:09:43Z" and c.attrs["evidence"]
    assert r.values("domain") == {"www.example.com", "example.com"}  # *.example.com -> example.com
    assert r.get("domain", "example.com").attrs["wildcard_cert"] is True
    assert "evil..bad" not in r.values("domain")
    assert (ent.id, "domain:www.example.com") in r.rels("issued_for")
    assert r.values("ip") == {"93.184.215.14"} and r.values("email") == {"hostmaster@example.com"}
    assert r.values("organization") == {"Example Org"}
    assert not r.rels("same_as")  # input already canonical
    assert ctx.http.calls[0][1] == f"https://crt.sh/?d={LEAF_SHA256}"


async def test_crtsh_cert_by_id_links_canonical_fingerprint():
    ent = Entity("certificate", "crt.sh:987654")
    ctx = FakeContext(CrtShCertificate)
    ctx.http.add("https://crt.sh/", resp(LEAF_PEM), params={"d": "987654"})
    r = await run_module(CrtShCertificate, ctx, ent)
    assert (ent.id, f"certificate:sha256:{LEAF_SHA256}") in r.rels("same_as")


async def test_crtsh_cert_mismatch_notfound_garbage_huge_and_unsupported():
    ent = Entity("certificate", f"sha256:{LEAF_SHA256}")
    ctx = FakeContext(CrtShCertificate)
    ctx.http.add("https://crt.sh/", resp(CA_PEM), params={"d": LEAF_SHA256})  # wrong cert served
    with pytest.raises(ModuleError, match="does not match"):
        await run_module(CrtShCertificate, ctx, ent)

    ctx = FakeContext(CrtShCertificate)
    ctx.http.add("https://crt.sh/", resp("Certificate not found", status=404), params={"d": LEAF_SHA256})
    r = await run_module(CrtShCertificate, ctx, ent)
    assert not r.entities and any("not found" in log.message for log in r.logs)

    ctx = FakeContext(CrtShCertificate)
    ctx.http.add("https://crt.sh/", resp("<html>busy</html>"), params={"d": LEAF_SHA256})
    with pytest.raises(ModuleError, match="not a parseable certificate"):
        await run_module(CrtShCertificate, ctx, ent)

    ctx = FakeContext(CrtShCertificate)
    ctx.http.add("https://crt.sh/", resp(LEAF_PEM * 1000), params={"d": LEAF_SHA256})
    with pytest.raises(ModuleError, match="size limit"):
        await run_module(CrtShCertificate, ctx, ent)

    ctx = FakeContext(CrtShCertificate)
    r = await run_module(CrtShCertificate, ctx, Entity("certificate", "Let's Encrypt R3"))
    assert not ctx.http.calls and r.logs[0].code == "not_a_name_there"


# --------------------------------------------------------------------------- hashlookup
SHA1 = "fffffdac1b1b4c513896c805c2c698d9688be69f"
HL_RECORD = {
    "CRC32": "CBD64CD9",
    "FileName": ".rela.dyn",
    "FileSize": "240",
    "MD5": "131312A96CAD4ACAA7E2631A34A0D47C",
    "OpSystemCode": {
        "MfgCode": "1006",
        "OpSystemCode": "362",
        "OpSystemName": "TBD",
        "OpSystemVersion": "none",
    },
    "ProductCode": {
        "ApplicationType": "Operating System",
        "Language": "English",
        "MfgCode": "1722",
        "OpSystemCode": "599",
        "ProductCode": "163709",
        "ProductName": "BlackArch Linux",
        "ProductVersion": "2017.03.01",
    },
    "SHA-1": SHA1.upper(),
    "SHA-256": "not-a-sha256",
    "SpecialCode": "",
    "hashlookup:parent-total": 2,
    "parents": [
        {"SHA-1": "0844D3CB657F353AB2CE1DB164CE6BDFFD2BB6FD", "FileName": "pkg.tar.xz"},
        {"SHA-1": "bogus"},
        "str",
    ],
    "hashlookup:trust": 55,
}


async def test_hashlookup_known_file():
    ent = Entity("hash", SHA1)
    ctx = FakeContext(Hashlookup)
    ctx.http.add(f"https://hashlookup.circl.lu/lookup/sha1/{SHA1.upper()}", resp(HL_RECORD))
    r = await run_module(Hashlookup, ctx, ent)
    hl = r.get("hash", SHA1).attrs["hashlookup"]
    assert hl["known"] is True and hl["file_name"] == ".rela.dyn" and hl["product"] == "BlackArch Linux"
    assert hl["trust"] == 55 and hl["parent_total"] == 2
    assert hl["parents"] == [{"sha1": "0844d3cb657f353ab2ce1db164ce6bdffd2bb6fd", "file_name": "pkg.tar.xz"}]
    assert r.values("hash") == {SHA1, "131312a96cad4acaa7e2631a34a0d47c"}  # bad SHA-256 ignored
    assert (ent.id, "hash:131312a96cad4acaa7e2631a34a0d47c") in r.rels("same_as")
    assert len(r.evidence) == 1


async def test_hashlookup_not_found_unsupported_bad_and_garbage():
    md5 = "d41d8cd98f00b204e9800998ecf8427e"
    ctx = FakeContext(Hashlookup)
    ctx.http.add(
        f"https://hashlookup.circl.lu/lookup/md5/{md5.upper()}",
        resp({"message": "Non existing MD5", "query": md5}, status=404),
    )
    r = await run_module(Hashlookup, ctx, Entity("hash", md5))
    assert r.get("hash", md5).attrs["hashlookup"] == {"known": False}

    ctx = FakeContext(Hashlookup)
    r = await run_module(Hashlookup, ctx, Entity("hash", "ab" * 64))  # sha512: unsupported
    assert not ctx.http.calls and "only MD5" in r.logs[0].message

    for status, body, match in [
        (400, {"message": "SHA1 value incorrect"}, "rejected"),
        (200, b"<html>maintenance</html>", "not valid JSON"),
        (200, b"[1,2,3]", "unexpected response shape"),
        (200, b"{" + b'"a":' * 50_000 + b"1", "not valid JSON"),
        (200, b"x" * 3_000_000, "size limit"),
        (503, b"", "unexpected HTTP status"),
    ]:
        ctx = FakeContext(Hashlookup)
        ctx.http.add(f"https://hashlookup.circl.lu/lookup/sha1/{SHA1.upper()}", resp(body, status=status))
        with pytest.raises(ModuleError, match=match):
            await run_module(Hashlookup, ctx, Entity("hash", SHA1))


# --------------------------------------------------------------------------- GLEIF
def _lei_record(lei: str, name: str, ocid: str | None = None) -> dict:
    return {
        "type": "lei-records",
        "id": lei,
        "attributes": {
            "lei": lei,
            "entity": {
                "legalName": {"name": name, "language": "en"},
                "otherNames": [
                    {"name": f"{name} (Trading)", "language": "en", "type": "TRADING_OR_OPERATING_NAME"}
                ],
                "legalAddress": {
                    "language": "en",
                    "addressLines": ["1 Example Street"],
                    "city": "Springfield",
                    "region": "US-IL",
                    "country": "US",
                    "postalCode": "62701",
                },
                "headquartersAddress": {
                    "addressLines": ["1 Example Street"],
                    "city": "Springfield",
                    "country": "US",
                },
                "registeredAt": {"id": "RA000602", "other": None},
                "registeredAs": "1234567",
                "jurisdiction": "US-DE",
                "category": "GENERAL",
                "legalForm": {"id": "XTIQ", "other": None},
                "status": "ACTIVE",
                "creationDate": "1999-01-01T00:00:00Z",
            },
            "registration": {
                "initialRegistrationDate": "2014-01-01T00:00:00Z",
                "lastUpdateDate": "2026-06-01T00:00:00Z",
                "status": "ISSUED",
                "nextRenewalDate": "2027-06-01T00:00:00Z",
            },
            "bic": None,
            "ocid": ocid,
        },
        "links": {"self": f"https://api.gleif.org/api/v1/lei-records/{lei}"},
    }


GLEIF_DOC = {
    "meta": {"pagination": {"currentPage": 1, "perPage": 10, "from": 1, "to": 3, "total": 42, "lastPage": 5}},
    "data": [
        _lei_record("5493001KJTIIGC8Y1R12", "Example Corp", ocid="us_de/1234567"),
        _lei_record("5493009ZZZZZZZZZZZ99", "Example Corp Holdings", ocid="../../evil"),
        _lei_record("not-a-lei", "Broken Inc"),
        {"type": "lei-records", "attributes": "garbage"},
        "x",
    ],
}
GLEIF_PARAMS = {"filter[fulltext]": "Example Corp", "page[size]": "10"}


async def test_gleif_candidates():
    org = Entity("organization", "Example Corp")
    ctx = FakeContext(Gleif)
    ctx.http.add("https://api.gleif.org/api/v1/lei-records", resp(GLEIF_DOC), params=GLEIF_PARAMS)
    r = await run_module(Gleif, ctx, org)
    assert r.values("organization") == {"Example Corp", "Example Corp Holdings"}
    exact = r.get("organization", "Example Corp").attrs
    assert exact["leis"] == ["5493001KJTIIGC8Y1R12"]
    rec = exact["gleif_records"][0]
    assert rec["jurisdiction"] == "US-DE" and rec["legal_address"]["city"] == "Springfield"
    assert rec["opencorporates_url"] == "https://opencorporates.com/companies/us_de/1234567"
    other = r.get("organization", "Example Corp Holdings").attrs["gleif_records"][0]
    assert "opencorporates_url" not in other  # path-traversal ocid dropped
    rels = [x for x in r.relations if x.kind == "mentions"]
    assert len(rels) == 1 and rels[0].attrs["candidate"] is True  # never "same_as" from a name match
    assert any("42 matching" in log.message for log in r.logs)
    call = ctx.http.calls[0][1]
    assert call.startswith("https://api.gleif.org/api/v1/lei-records?") and "filter%5Bfulltext%5D" in call


async def test_gleif_empty_garbage_and_bounds():
    org = Entity("organization", "Example Corp")
    ctx = FakeContext(Gleif)
    ctx.http.add("https://api.gleif.org/api/v1/lei-records", resp({"data": []}), params=GLEIF_PARAMS)
    r = await run_module(Gleif, ctx, org)
    assert not r.entities and "no LEI" in r.logs[0].message

    ctx = FakeContext(Gleif)
    ctx.http.add("https://api.gleif.org/api/v1/lei-records", resp(b"<html/>"), params=GLEIF_PARAMS)
    with pytest.raises(ModuleError, match="not valid JSON"):
        await run_module(Gleif, ctx, org)

    ctx = FakeContext(Gleif)
    r = await run_module(Gleif, ctx, Entity("organization", "x" * 500))
    assert not ctx.http.calls and r.logs[0].code == "text_too_long"


async def test_org_registry_links_no_network():
    ctx = FakeContext(OrgRegistryLinks)
    r = await run_module(OrgRegistryLinks, ctx, Entity("organization", "Smith & Sons <Ltd>"))
    links = r.get("organization", "Smith & Sons <Ltd>").attrs["registry_links"]
    assert links["opencorporates"] == "https://opencorporates.com/companies?q=Smith+%26+Sons+%3CLtd%3E"
    assert set(links) == {"opencorporates", "gleif_search", "uk_companies_house", "sec_edgar", "wikidata"}
    assert not ctx.http.calls and OrgRegistryLinks.hosts == ()


# --------------------------------------------------------------------------- Shodan
KEY = "SHODANTESTKEY0123456789abcdef"
IP = Entity("ip", "93.184.215.14")
SHODAN_REC = {
    "ip_str": "93.184.215.14",
    "hostnames": ["www.example.com", "bad host"],
    "domains": ["example.com"],
    "org": "Edgecast Inc.",
    "isp": "Edgecast Inc.",
    "asn": "AS15133",
    "country_code": "US",
    "city": "Norwell",
    "os": None,
    "ports": [80, 443, 99999, "x"],
    "vulns": ["CVE-2023-44487"],
    "last_update": "2026-12-20T10:00:00.000000",
    "tags": ["cdn"],
    "data": [
        {
            "port": 443,
            "transport": "tcp",
            "product": "nginx",
            "version": "1.25.3",
            "cpe23": ["cpe:2.3:a:f5:nginx:1.25.3"],
            "http": {"title": "<script>alert(1)</script>"},
            "ssl": {"cert": {"subject": {"CN": "www.example.com"}}},
            "data": "HTTP/1.1 200 OK\r\n" * 10,
        },
        {"port": 80, "transport": "tcp", "product": "nginx"},
        {"port": True},
        "junk",
    ],
}


async def test_shodan_host_record():
    ctx = FakeContext(ShodanHost, secrets={"shodan_api_key": KEY})
    ctx.http.add("https://api.shodan.io/shodan/host/93.184.215.14", resp(SHODAN_REC), params={"key": KEY})
    r = await run_module(ShodanHost, ctx, IP)
    sh = r.get("ip", "93.184.215.14").attrs["shodan"]
    assert sh["ports"] == [80, 443] and sh["vulns_reported"] == ["CVE-2023-44487"]
    assert (
        sh["services"][0]["product"] == "nginx"
        and sh["services"][0]["http_title"] == "<script>alert(1)</script>"
    )
    assert len(sh["services"]) == 2
    assert r.values("asn") == {"AS15133"} and r.values("domain") == {"www.example.com", "example.com"}
    assert ("domain:www.example.com", IP.id) in r.rels("resolves_to")
    assert r.values("technology") == {"nginx"}
    # the key never leaves the request: not in evidence metadata, attrs or logs
    assert all(KEY not in e.url for e in r.evidence)
    assert KEY not in json.dumps([e.to_dict() for e in r.entities]) + repr(r.logs)
    assert all(KEY.encode() not in b for b in ctx.evidence.values())


async def test_shodan_skips_without_key_and_handles_errors():
    ctx = FakeContext(ShodanHost)
    with pytest.raises(ModuleError) as err:
        await run_module(ShodanHost, ctx, IP)
    assert not ctx.http.calls and err.value.code == "needs_key"
    assert ShodanHost.requires_secrets == ("shodan_api_key",)

    ctx = FakeContext(ShodanHost, secrets={"shodan_api_key": KEY})
    ctx.http.add(
        "https://api.shodan.io/shodan/host/93.184.215.14",
        resp({"error": "No information available for that IP."}, status=404),
        params={"key": KEY},
    )
    r = await run_module(ShodanHost, ctx, IP)
    assert not r.entities

    for status, body, match in [
        (401, {"error": "Invalid API key"}, "access denied"),
        (200, b"not json " + KEY.encode(), "not valid JSON"),
        (200, b"x" * 6_000_000, "size limit"),
    ]:
        ctx = FakeContext(ShodanHost, secrets={"shodan_api_key": KEY})
        ctx.http.add(
            "https://api.shodan.io/shodan/host/93.184.215.14", resp(body, status=status), params={"key": KEY}
        )
        with pytest.raises(ModuleError, match=match) as ei:
            await run_module(ShodanHost, ctx, IP)
        assert KEY not in str(ei.value)
        assert all(KEY.encode() not in b for b in ctx.evidence.values())

    ctx = FakeContext(ShodanHost, secrets={"shodan_api_key": "a&b=c"})
    with pytest.raises(ModuleError, match="invalid format"):
        await run_module(ShodanHost, ctx, IP)


# --------------------------------------------------------------------------- dnsrecon
def _dnsrecon_json() -> bytes:
    data = [
        {"domain": "example.com", "type": "SOA", "mname": "ns.icann.org", "address": "199.4.138.53"},
        {
            "domain": "example.com",
            "type": "NS",
            "target": "a.iana-servers.net",
            "address": "199.43.135.53",
            "recursive": "False",
            "Version": "",
        },
        {"domain": "example.com", "type": "MX", "exchange": "mail.example.com", "address": "93.184.215.20"},
        {"domain": "example.com", "type": "A", "name": "example.com", "address": "93.184.215.14"},
        {
            "domain": "example.com",
            "type": "AAAA",
            "name": "example.com",
            "address": "2606:2800:21f:cb07:6820:80da:af6b:8b2c",
        },
        {"domain": "example.com", "type": "CNAME", "name": "www.example.com", "address": "edge.cdn.net"},
        {"domain": "example.com", "type": "A", "name": "attacker.net", "address": "6.6.6.6"},
        {"domain": "example.com", "type": "TXT", "name": "example.com", "strings": "v=spf1 -all"},
        {"domain": "example.com", "type": "SPF", "strings": "v=spf1 -all"},
        {
            "domain": "example.com",
            "type": "SRV",
            "name": "_sip._tcp.example.com",
            "target": "sip.example.com",
            "address": "93.184.215.30",
            "port": "5060",
        },
        {"domain": "example.com", "type": "A", "name": "x.example.com", "address": "not-an-ip"},
        {"type": "info", "zone_transfer": "failed"},
        "garbage",
    ]
    scaninfo = {
        "type": "ScanInfo",
        "arguments": "dnsrecon -t std -d example.com",
        "date": "2026-12-22 01:00:00",
    }
    return json.dumps([scaninfo, *data], sort_keys=True, indent=4, separators=(",", ": ")).encode()


async def test_dnsrecon_argv_and_parsing():
    ctx = FakeContext(DnsRecon)
    ctx.bins["dnsrecon"] = BinResult(returncode=0, stdout=_dnsrecon_json(), stderr=b"2026 INFO std: ...")
    r = await run_module(DnsRecon, ctx, DOM)
    argv = ctx.bin_calls[0]["argv"]
    assert argv[:5] == ["dnsrecon", "-t", "std", "-d", "example.com"]
    assert {"--disable_check_recursion", "--disable_check_bindversion", "--disable_check_nxdomain"} <= set(
        argv
    )
    assert argv[-2:] == ["-j", "/dev/stdout"]
    assert not {"-a", "-z", "-s", "-w", "-b", "-y", "-k", "-D", "--shodan", "brt", "zonewalk"} & set(argv)
    assert DnsRecon.level == "active"
    assert ("domain:example.com", "domain:a.iana-servers.net") in r.rels("name_server")
    assert ("domain:example.com", "domain:mail.example.com") in r.rels("mail_handled_by")
    assert ("domain:mail.example.com", "ip:93.184.215.20") in r.rels("resolves_to")
    assert ("domain:example.com", "ip:2606:2800:21f:cb07:6820:80da:af6b:8b2c") in r.rels("resolves_to")
    assert ("domain:www.example.com", "domain:edge.cdn.net") in r.rels("links_to")
    assert ("domain:example.com", "domain:sip.example.com") in r.rels("links_to")
    assert "attacker.net" not in r.values("domain") and "6.6.6.6" not in r.values("ip")
    assert r.get("domain", "example.com").attrs["dnsrecon_txt"] == ["v=spf1 -all", "v=spf1 -all"]


@pytest.mark.parametrize(
    "out",
    [
        b"",
        b"not json at all",
        b"[" * 100_000,
        b'{"type": "A"}',
        b"[1, 2, {}]",
        b"[" + b'{"type":"A"},' * 30_000 + b"{}]",
    ],
)
def test_dnsrecon_parse_garbage_and_huge(out):
    recs = parse_records(out)
    assert isinstance(recs, list) and len(recs) <= 20_000


async def test_dnsrecon_failure_and_garbage_output():
    ctx = FakeContext(DnsRecon)
    ctx.bins["dnsrecon"] = BinResult(
        returncode=1, stdout=b"", stderr=b"Could not resolve domain: example.com"
    )
    with pytest.raises(ModuleError, match="exit 1"):
        await run_module(DnsRecon, ctx, DOM)
    ctx = FakeContext(DnsRecon)
    ctx.bins["dnsrecon"] = BinResult(returncode=0, stdout=b"\x00\xff garbage", stderr=b"")
    with pytest.raises(ModuleError, match="no records could be parsed"):
        await run_module(DnsRecon, ctx, DOM)


async def test_dnsrecon_refuses_option_like_value():
    ctx = FakeContext(DnsRecon)
    evil = Entity("domain", "example.com")
    evil.value = "-a.example.com"  # bypass normalisation to prove the argv guard
    with pytest.raises(ModuleError, match="unsafe"):
        await run_module(DnsRecon, ctx, evil)
    assert not ctx.bin_calls


# --------------------------------------------------------------------------- waymore
WAYMORE_OUT = b"\n".join(
    [
        b"https://example.com/",
        b"http://www.example.com/login.php?next=/admin",
        b"https://api.example.com:8443/v1/users",
        b"dev.example.com/old/",
        b"https://evil.com/?u=example.com",
        b"https://notexample.com/",
        b"\x1b[31mhttps://example.com/colored\x1b[0m",
        b"javascript:alert(1)",
        b"https://example.com/" + b"a" * 5000,
        b"with space https://example.com/x",
        b"\xff\xfe",
    ]
)


def test_waymore_parse_links():
    urls, considered = parse_links(WAYMORE_OUT, "example.com", 100)
    assert urls == [
        "https://example.com/",
        "http://www.example.com/login.php?next=/admin",
        "https://api.example.com:8443/v1/users",
        "http://dev.example.com/old/",
        "https://example.com/colored",
    ]
    assert considered >= 5
    urls, _ = parse_links(b"\n".join(b"https://example.com/%d" % i for i in range(10_000)), "example.com", 50)
    assert len(urls) == 50


async def test_waymore_module():
    ctx = FakeContext(
        Waymore,
        settings={"modules": {"infra.waymore": {"providers": ["wayback", "intelx", "virustotal", "otx"]}}},
    )
    ctx.bins["waymore"] = BinResult(returncode=0, stdout=WAYMORE_OUT, stderr=b"")
    r = await run_module(Waymore, ctx, DOM)
    call = ctx.bin_calls[0]
    argv = call["argv"]
    assert argv[:3] == ["waymore", "-mode", "U"]
    assert argv[argv.index("--providers") + 1] == "wayback,otx"
    assert "example.com" not in argv and "-i" not in argv  # target only on stdin
    assert call["stdin"] == b"example.com\n"
    assert not {"R", "B", "-oR", "-nd", "--notify-discord", "-c"} & set(argv)
    assert any("intelx" in log.message for log in r.logs)
    assert "https://api.example.com:8443/v1/users" in r.values("url")
    assert {"www.example.com", "api.example.com", "dev.example.com"} <= r.values("domain")
    assert "evil.com" not in r.values("domain")
    assert ("domain:dev.example.com", DOM.id) in r.rels("subdomain_of")


async def test_waymore_refuses_only_unsafe_providers_and_failures():
    ctx = FakeContext(Waymore, settings={"modules": {"infra.waymore": {"providers": "intelx,virustotal"}}})
    with pytest.raises(ModuleError, match="no allowed providers"):
        await run_module(Waymore, ctx, DOM)
    assert not ctx.bin_calls

    ctx = FakeContext(Waymore)
    ctx.bins["waymore"] = BinResult(returncode=1, stdout=b"", stderr=b"Traceback ...")
    with pytest.raises(ModuleError, match="exit 1"):
        await run_module(Waymore, ctx, DOM)

    ctx = FakeContext(Waymore)
    ctx.bins["waymore"] = BinResult(
        returncode=0, stdout=b"garbage line\n" * 1000 + b"\x00" * 1000, stderr=b""
    )
    r = await run_module(Waymore, ctx, DOM)
    assert not r.values("url")

    ctx = FakeContext(Waymore)
    big = b"\n".join(b"https://s%d.example.com/p" % i for i in range(60_000))
    ctx.bins["waymore"] = BinResult(returncode=0, stdout=big, stderr=b"", timed_out=True)
    r = await run_module(Waymore, ctx, DOM)
    assert len(r.values("url")) == 5000
    assert any("timed out" in log.message for log in r.logs) and any(
        "stopped at" in log.message for log in r.logs
    )


# --------------------------------------------------------------------------- registry-wide guards
def test_new_modules_registered_and_declared():
    names = {m.name for m in MODULES}
    assert {
        "infra.crtsh_cert",
        "infra.hashlookup",
        "infra.gleif",
        "infra.org_registry_links",
        "infra.shodan_host",
        "infra.dnsrecon",
        "infra.waymore",
    } <= names
    for m in MODULES:
        if m.requires_bins:
            assert m.hosts == ()  # wrappers never use ctx.http
        assert m.level in ("passive", "direct", "active")
    assert DnsRecon.requires_bins == ("dnsrecon",) and Waymore.requires_bins == ("waymore",)
    # no amass wrapper: amass v5 `enum` auto-starts an unauthenticated engine on :4000 (see report)
    assert not any("amass" in b for m in MODULES for b in m.requires_bins)


def test_pem_helper_roundtrip():
    der = pem_to_der(LEAF_PEM)
    assert pem_to_der(der) == der
    wrapped = b"junk\n" + LEAF_PEM + b"\n" + CA_PEM
    assert parse_cert(wrapped).sha256 == LEAF_SHA256
    assert base64.b64encode(der)[:10] == b"MIICKTCCAd"
