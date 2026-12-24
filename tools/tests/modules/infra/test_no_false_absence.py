"""Offline tests: "could not ask" is never reported as "there is none", and tools that exit 0 after a
network failure end in an error. Tool output below is shortened from
what the pinned Kali versions print without a network (2026-12-23); the 429 lines are synthetic."""

from __future__ import annotations

import pytest
from conftest import FakeContext, resp, run_module

from osint_os.core.entities import Entity
from osint_os.core.module import BinResult, ModuleError
from osint_os.modules import REGISTRY
from osint_os.modules.infra._common import tool_error_code
from osint_os.modules.infra.asn import CymruAsn
from osint_os.modules.infra.dns import DnsRecords
from osint_os.modules.infra.dnsrecon import DnsRecon
from osint_os.modules.infra.internetdb import InternetDb
from osint_os.modules.infra.ptr import ReverseDns
from osint_os.modules.infra.theharvester import SAFE_SOURCES, TheHarvester
from osint_os.modules.infra.waymore import Waymore
from osint_os.modules.media.gallerydl import GalleryDlMeta
from osint_os.modules.media.ytdlp import YtDlpMeta
from osint_os.modules.person.email_domain import EmailDomain
from osint_os.modules.person.gitxray import GitXray
from osint_os.modules.person.username_tools import Maigret

DOM = Entity("domain", "example.com")
IP = Entity("ip", "8.8.8.8")
MAIL = Entity("email", "a@example.com")
URL = Entity("url", "https://example.org/x")
REPO = Entity("url", "https://github.com/octo-org/demo")
USER = Entity("username", "johndoe")


async def _code(module, ctx, entity) -> str:
    with pytest.raises(ModuleError) as err:
        await run_module(module, ctx, entity)
    assert not ctx.evidence
    return err.value.code


@pytest.mark.parametrize(("module", "entity"), [
    (DnsRecords, DOM), (ReverseDns, IP), (CymruAsn, IP), (EmailDomain, MAIL)])
async def test_dns_modules_offline(module, entity):
    ctx = FakeContext(module)
    ctx.dns.offline = True
    assert await _code(module, ctx, entity) == "offline"
    assert len(ctx.dns.calls) <= 2      # does not wait for every time-out


async def test_dns_partial_failure_is_unknown_not_absent():
    ctx = FakeContext(DnsRecords)
    ctx.dns.add("example.com", "A", ["93.184.215.14"])
    ctx.dns.fail("example.com", "TXT")
    ctx.dns.fail("_dmarc.example.com", "TXT")
    r = await run_module(DnsRecords, ctx, DOM)
    attrs = r.get("domain", "example.com").attrs
    text = repr(attrs)
    assert "TXT example.com" in text and "TXT _dmarc.example.com" in text
    assert "'present': False" not in text and "spf" not in attrs and "dmarc" not in attrs


async def test_email_domain_partial_failure_and_parent_dmarc():
    ctx = FakeContext(EmailDomain)
    ctx.dns.add("example.com", "MX", ["10 mx.example.com."])
    ctx.dns.fail("_dmarc.example.com", "TXT")
    r = await run_module(EmailDomain, ctx, MAIL)
    text = repr([e.attrs for e in r.entities])
    assert "_dmarc.example.com" in text and "'dmarc': {'present': False" not in text
    ctx = FakeContext(EmailDomain)
    ctx.dns.add("_dmarc.example.com", "TXT", ['"v=DMARC1; p=reject"'])
    r = await run_module(EmailDomain, ctx, Entity("email", "a@mail.example.com"))
    assert "'inherited_from': 'example.com'" in repr([e.attrs for e in r.entities])


async def test_ptr_does_not_deny_fcrdns_when_the_forward_lookup_failed():
    ctx = FakeContext(ReverseDns)
    ctx.dns.add("8.8.8.8.in-addr.arpa", "PTR", ["dns.google."])
    ctx.dns.fail("dns.google", "A")
    ctx.dns.fail("dns.google", "AAAA")
    r = await run_module(ReverseDns, ctx, IP)
    assert "fcrdns" not in r.get("domain", "dns.google").attrs


WAYMORE_ERR = (b"[ ERR ] Error from Wayback Machine: HTTPSConnectionPool(host='web.archive.org'): "
               b"Failed to resolve 'web.archive.org' ([Errno -3] Temporary failure in name resolution)\n")
MAIGRET_OUT = (b'[*] Checking username johndoe on:\n[!] Too many errors of type "Connecting failure (DNS)" '
               b'(94.92%)\n[!] Too many errors of type "Connecting failure" (5.08%)\n')
DNSRECON_ERR = b"2026-12-23T00:00:00.000 ERROR Could not resolve domain: [Errno 101] Network is unreachable\n"
GALLERY_OUT = (b'[[-1, {"error": "HttpError", "message": "HTTPSConnectionPool: '
               b"Failed to resolve 'api.imgur.com' ([Errno -3] Temporary failure in name resolution)\"}]]")
YTDLP_ERR = (b"ERROR: [youtube] x: Unable to download API page: [Errno -3] Temporary failure in name "
             b"resolution\n")
GITXRAY_OUT = (b"HTTPSConnectionPool(host='api.github.com', port=443): Max retries exceeded (Caused by "
               b"NameResolutionError('Temporary failure in name resolution'))\n")
SCANINFO = b'[{"type": "ScanInfo", "arguments": "x", "date": "2026"}]'


@pytest.mark.parametrize(("module", "tool", "entity", "result"), [
    (Waymore, "waymore", DOM, BinResult(0, b"", WAYMORE_ERR)),
    (Maigret, "maigret", USER, BinResult(0, MAIGRET_OUT, b"")),
    (DnsRecon, "dnsrecon", DOM, BinResult(0, SCANINFO, DNSRECON_ERR)),
    (GalleryDlMeta, "gallery-dl", URL, BinResult(0, GALLERY_OUT, b"")),
    (YtDlpMeta, "yt-dlp", URL, BinResult(1, b"", YTDLP_ERR)),
    (GitXray, "gitxray", REPO, BinResult(255, GITXRAY_OUT, b"")),
])
async def test_wrappers_offline(module, tool, entity, result):
    ctx = FakeContext(module)
    ctx.dns.add("example.org", "A", ["93.184.215.14"])
    ctx.bins[tool] = result
    assert await _code(module, ctx, entity) == "offline"
    ctx.bins[tool] = BinResult(-9, b"", b"", timed_out=True)
    assert await _code(module, ctx, entity) == "timeout"


@pytest.mark.parametrize(("module", "tool", "entity", "result"), [
    (Waymore, "waymore", DOM, BinResult(0, b"", b"[ 429 ] URLScan rate limit reached\n")),
    (GalleryDlMeta, "gallery-dl", URL,
     BinResult(0, b'[[-1, {"error": "HttpError", "message": "429 Too Many Requests"}]]', b"")),
    (YtDlpMeta, "yt-dlp", URL, BinResult(1, b"", b"ERROR: HTTP Error 429: Too Many Requests\n")),
])
async def test_wrappers_rate_limited(module, tool, entity, result):
    ctx = FakeContext(module)
    ctx.dns.add("example.org", "A", ["93.184.215.14"])
    ctx.bins[tool] = result
    assert await _code(module, ctx, entity) == "rate_limited"


async def test_theharvester_empty_result():
    empty = BinResult(0, b"[*] Target: example.com\n[*] No IPs found.\n[*] No hosts found.\n", b"")
    ctx = FakeContext(TheHarvester)
    ctx.bins["theHarvester"] = empty
    ctx.dns.offline = True
    assert await _code(TheHarvester, ctx, DOM) == "offline"
    assert {name for name, _ in ctx.dns.calls} <= set(SAFE_SOURCES.values())    # never the target
    ctx = FakeContext(TheHarvester)
    ctx.bins["theHarvester"] = empty
    r = await run_module(TheHarvester, ctx, DOM)
    assert not ctx.evidence and any("not proof" in x.message for x in r.logs)
    assert "hackertarget" not in SAFE_SOURCES


async def test_partial_failures_keep_results_and_warn():
    ctx = FakeContext(Waymore)
    ctx.bins["waymore"] = BinResult(0, b"https://example.com/a\n", WAYMORE_ERR)
    r = await run_module(Waymore, ctx, DOM)
    assert "https://example.com/a" in r.values("url") and any("may be missing" in x.message for x in r.logs)
    ctx = FakeContext(Maigret)
    ctx.bins["maigret"] = BinResult(0, b"[+] GitHub: https://github.com/johndoe\n" + MAIGRET_OUT, b"")
    r = await run_module(Maigret, ctx, USER)
    assert r.values("account") and any("100%" in x.message for x in r.logs)


async def test_nothing_found_is_still_ok():
    ctx = FakeContext(Waymore)
    ctx.bins["waymore"] = BinResult(0, b"", b"")
    r = await run_module(Waymore, ctx, DOM)
    assert not ctx.evidence and not r.entities
    ctx = FakeContext(DnsRecon)
    ctx.bins["dnsrecon"] = BinResult(0, SCANINFO, b"x ERROR The domain does not exist: NXDOMAIN\n")
    r = await run_module(DnsRecon, ctx, DOM)
    assert not r.entities and "no records" in r.logs[0].message


def test_tool_error_code():
    assert tool_error_code("HTTP 429 Too Many Requests") == "rate_limited"
    assert tool_error_code("something else") == "error"


def test_module_metadata():
    asks_dns = {m.name for m in REGISTRY.values() if m.resolves_target}
    assert asks_dns == {"infra.dns", "infra.ptr", "infra.dnsrecon", "person.email_domain", "media.gallerydl",
                        "media.ytdlp", "person.maigret"}
    for m in REGISTRY.values():
        i = m.info()
        assert i["title_ko"] and i["description_ko"], m.name
    assert not {"person.sherlock", "infra.subfinder"} & REGISTRY.keys()


# ------------------------------------------------------------------ internetdb
IDB = "https://internetdb.shodan.io/8.8.8.8"


async def test_internetdb():
    ctx = FakeContext(InternetDb)
    ctx.http.add(IDB, resp({"ip": "8.8.8.8", "ports": [443, 53, True, 99999, "x"], "cpes": ["cpe:/a:x:y:1"],
                            "hostnames": ["dns.google", "<b>"], "tags": ["cdn"],
                            "vulns": ["CVE-2021-1234", "CVE-1; rm"]}))
    r = await run_module(InternetDb, ctx, IP)
    data = r.get("ip", "8.8.8.8").attrs["internetdb"]
    assert data["ports"] == [53, 443] and data["cves_guessed_from_version"] == ["CVE-2021-1234"]
    assert "guessed" in data["note"] and "non-commercial" in InternetDb.description
    assert r.values("domain") == {"dns.google"}


async def test_internetdb_edges():
    ctx = FakeContext(InternetDb)
    r = await run_module(InternetDb, ctx, Entity("ip", "192.168.0.1"))
    assert not ctx.http.calls and not r.entities
    ctx.http.add(IDB, resp({"detail": "No information available"}, status=404))
    assert not (await run_module(InternetDb, ctx, IP)).entities
    ctx.http.add(IDB, resp({"ip": "1.1.1.1", "ports": [1]}))
    with pytest.raises(ModuleError, match="not about this address"):
        await run_module(InternetDb, ctx, IP)
    ctx = FakeContext(InternetDb)
    ctx.http.add(IDB, resp(b"", status=429))
    assert await _code(InternetDb, ctx, IP) == "rate_limited"


@pytest.mark.parametrize("module", [GalleryDlMeta, YtDlpMeta])
async def test_url_tools_do_not_start_when_the_host_cannot_be_checked(module):
    ctx = FakeContext(module)
    ctx.dns.offline = True
    assert await _code(module, ctx, URL) == "offline" and not ctx.bin_calls


async def test_partial_answers_name_what_is_unknown():
    """A watch goes on comparing the rest (core/watch.py)."""
    def about(r):
        return [x.about for x in r.logs if x.code == "partial"]
    ctx = FakeContext(DnsRecords)
    ctx.dns.add("example.com", "A", ["93.184.215.14"])
    ctx.dns.fail("example.com", "CAA")
    ctx.dns.fail("example.com", "NS")
    assert about(await run_module(DnsRecords, ctx, DOM)) == [("dns.caa", "name_server")]
    ctx = FakeContext(EmailDomain)
    ctx.dns.add("example.com", "MX", ["10 mx.example.com."])
    ctx.dns.fail("_dmarc.example.com", "TXT")
    assert about(await run_module(EmailDomain, ctx, MAIL)) == [("email_domain.dmarc", "mail.dmarc")]
    ctx = FakeContext(ReverseDns)
    ctx.dns.add("8.8.8.8.in-addr.arpa", "PTR", ["dns.google."])
    ctx.dns.fail("dns.google", "A")
    assert about(await run_module(ReverseDns, ctx, Entity("ip", "8.8.8.8"))) == [("fcrdns",)]


async def test_dns_no_record_at_all_says_nothing_about_dmarc():
    r = await run_module(DnsRecords, FakeContext(DnsRecords), DOM)
    assert r.get("domain", "example.com").attrs["dns"] == {} and [x.code for x in r.logs] == ["no_result"]
