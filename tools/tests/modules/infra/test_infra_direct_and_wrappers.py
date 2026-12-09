"""Offline tests: infra.http_fingerprint (direct), MurmurHash3, subfinder and theHarvester wrappers."""

from __future__ import annotations

import base64
import json

import pytest
from conftest import FakeContext, resp, run_module

from osint_os.core.entities import Entity
from osint_os.core.module import BinResult, ModuleError
from osint_os.modules.infra._mmh3 import favicon_hash, murmur3_32
from osint_os.modules.infra.http_fingerprint import HttpFingerprint
from osint_os.modules.infra.subfinder import Subfinder
from osint_os.modules.infra.theharvester import TheHarvester, parse_output

DOM = Entity("domain", "example.com")


def test_murmur3_known_vectors():
    # reference values of the canonical C implementation / python-mmh3 (mmh3.hash)
    assert murmur3_32(b"") == 0
    assert murmur3_32(b"foo") == -156908512
    assert murmur3_32(b"hello") == 613153351
    assert murmur3_32(b"The quick brown fox jumps over the lazy dog") == 776992547
    assert murmur3_32(b"", seed=1) == 0x514E28B7
    assert murmur3_32(b"hello", signed=False) == 0x248BFA47


def test_favicon_hash_uses_mime_base64():
    data = bytes(range(256)) * 3
    b64 = base64.encodebytes(data)
    assert b64.count(b"\n") > 1 and b64.endswith(b"\n")
    assert favicon_hash(data) == murmur3_32(b64)


HTML = b"""<!doctype html><html><head><title>  Example
 Domain &amp; Co </title><meta name="generator" content="WordPress 6.4.2">
<link rel="shortcut icon" href="/static/fav.png"><link rel="icon" href="https://cdn.other.net/x.ico">
<script src="/wp-content/themes/x.js"></script></head><body><p>hi</body></html>"""
ICON = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64


def _site(ctx: FakeContext, https_ok: bool = True) -> None:
    hdrs = {
        "Content-Type": "text/html; charset=utf-8",
        "Server": "nginx/1.25.3",
        "X-Powered-By": "PHP/8.2.1",
        "Strict-Transport-Security": "max-age=63072000",
        "Set-Cookie": "PHPSESSID=abc; path=/",
        "CF-RAY": "8a1b2c3d4e5f-FRA",
    }
    if https_ok:
        ctx.http.add("https://example.com/", resp(HTML, headers=hdrs, final_url="https://example.com/"))
    else:
        ctx.http.add("https://example.com/", ConnectionError("tls handshake failed"))
        ctx.http.add("http://example.com/", resp(HTML, headers=hdrs))
    scheme = "https" if https_ok else "http"
    ctx.http.add(
        f"{scheme}://example.com/robots.txt",
        resp(
            "User-agent: *\nDisallow: /admin # secret\nDisallow: /admin\nSitemap: https://example.com/sm.xml\n",
            headers={"Content-Type": "text/plain"},
        ),
    )
    ctx.http.add(
        f"{scheme}://example.com/.well-known/security.txt",
        resp(
            "-----BEGIN PGP SIGNED MESSAGE-----\nContact: mailto:security@example.com\n"
            "Contact: https://example.com/vdp\nExpires: 2026-01-01T00:00:00.000Z\n",
            headers={"Content-Type": "text/plain"},
        ),
    )
    ctx.http.add(f"{scheme}://example.com/static/fav.png", resp(ICON, headers={"Content-Type": "image/png"}))


async def test_http_fingerprint_full():
    ctx = FakeContext(HttpFingerprint, target_host="example.com")
    _site(ctx)
    r = await run_module(HttpFingerprint, ctx, DOM)
    info = r.get("domain", "example.com").attrs["http"]
    assert info["status"] == 200 and info["title"] == "Example Domain & Co"
    assert "strict-transport-security" in info["security_headers_present"]
    assert "content-security-policy" in info["security_headers_missing"]
    assert info["robots"]["disallow"] == ["/admin"] and info["robots"]["sitemap"]
    assert info["security_txt"]["expires"] == ["2026-01-01T00:00:00.000Z"]
    assert info["favicon"]["mmh3"] == favicon_hash(ICON)
    assert info["favicon"]["shodan_query"] == f"http.favicon.hash:{favicon_hash(ICON)}"
    assert {"nginx", "PHP", "Cloudflare", "WordPress"} <= r.values("technology")
    assert "security@example.com" in r.values("email")
    # the off-site icon (cdn.other.net) was never requested
    assert not any("other.net" in c[1] for c in ctx.http.calls)
    assert len(ctx.http.calls) == 4
    rel_versions = {r_.attrs.get("version") for r_ in r.relations if r_.kind == "uses_technology"}
    assert "1.25.3" in rel_versions


async def test_http_fingerprint_falls_back_to_http_and_hostile_html():
    ctx = FakeContext(HttpFingerprint, target_host="example.com")
    _site(ctx, https_ok=False)
    r = await run_module(HttpFingerprint, ctx, DOM)
    assert r.get("url", "http://example.com/").attrs["http"]["status"] == 200
    assert any("failed" in log.message for log in r.logs)

    ctx = FakeContext(HttpFingerprint, target_host="example.com")
    evil = (
        b"<html><title>"
        + b"A" * 50_000
        + b"<link rel=icon href='data:image/png;base64,iVBORw0KGgo='>"
        + b"<" * 10000
        + b"</title>"
    )
    ctx.http.add("https://example.com/", resp(evil, headers={"content-type": "text/html"}))
    ctx.http.add(
        "https://example.com/robots.txt", resp("<html>soft 404</html>", headers={"content-type": "text/html"})
    )
    ctx.http.add("https://example.com/.well-known/security.txt", resp("", status=404))
    ctx.http.add("https://example.com/favicon.ico", resp("", status=404))
    r = await run_module(HttpFingerprint, ctx, DOM)
    info = r.get("domain", "example.com").attrs["http"]
    assert len(info.get("title", "")) <= 1001
    assert "robots" not in info


async def test_http_fingerprint_unreachable():
    ctx = FakeContext(HttpFingerprint, target_host="example.com")
    ctx.http.add("https://example.com/", TimeoutError("t"))
    ctx.http.add("http://example.com/", TimeoutError("t"))
    with pytest.raises(ModuleError, match="not reachable"):
        await run_module(HttpFingerprint, ctx, DOM)


async def test_http_fingerprint_is_direct_and_declares_no_third_party_hosts():
    assert HttpFingerprint.level == "direct" and HttpFingerprint.hosts == ()
    ctx = FakeContext(HttpFingerprint, target_host="other.org")  # runtime allows only the target
    with pytest.raises(ModuleError, match="egress"):
        await run_module(HttpFingerprint, ctx, DOM)


# ------------------------------------------------------------------ subfinder
async def test_subfinder_argv_and_parsing():
    ctx = FakeContext(Subfinder)
    lines = [
        {"host": "www.example.com", "input": "example.com", "sources": ["crtsh", "alienvault"]},
        {"host": "api.example.com", "input": "example.com", "source": "hackertarget"},
        {"host": "www.example.com", "input": "example.com", "source": "anubis"},
        {"host": "evil.com", "input": "example.com", "source": "x"},
        {"host": ["x"]},
        "str",
    ]
    out = b"\n".join(json.dumps(x).encode() for x in lines) + b"\nnot json\n" + b"{" * 100_000
    ctx.bins["subfinder"] = BinResult(returncode=0, stdout=out, stderr=b"")
    r = await run_module(Subfinder, ctx, DOM)
    assert r.values("domain") == {"www.example.com", "api.example.com"}
    assert r.get("domain", "www.example.com").attrs["subfinder_sources"] == ["alienvault", "anubis", "crtsh"]
    call = ctx.bin_calls[0]
    argv = call["argv"]
    assert argv[0] == "subfinder" and argv[-2:] == ["-d", "example.com"]
    assert "-nW" not in argv and "-active" not in argv and "-all" not in argv
    assert set(call["workdir_files"]) == {"config.yaml", "provider-config.yaml"}


async def test_subfinder_failure():
    ctx = FakeContext(Subfinder)
    ctx.bins["subfinder"] = BinResult(returncode=2, stdout=b"", stderr=b"flag provided but not defined")
    with pytest.raises(ModuleError, match="exit 2"):
        await run_module(Subfinder, ctx, DOM)


# ------------------------------------------------------------------ theHarvester
HARVEST = """\x1b[1;34m*******************************************************************\x1b[0m
*  theHarvester 4.11.1                                            *
[*] Target: example.com

[*] Searching Crtsh.
[*] IPs found: 2
-------------------
93.184.215.14
2606:2800:21f:cb07:6820:80da:af6b:8b2c

[*] Emails found: 3
----------------------
info@example.com
someone@gmail.com
not-an-email

[*] No people found.

[*] Hosts found: 4
---------------------
mail.example.com:93.184.215.20
www.example.com
dev.example.com:2001:db8::5
attacker.net:6.6.6.6
"""


def test_harvester_parse_output():
    sec = parse_output(HARVEST)
    assert sec["ips"] == ["93.184.215.14", "2606:2800:21f:cb07:6820:80da:af6b:8b2c"]
    assert len(sec["emails"]) == 3 and len(sec["hosts"]) == 4


async def test_theharvester_module():
    ctx = FakeContext(
        TheHarvester,
        settings={
            "modules": {
                "infra.theharvester": {"sources": ["crtsh", "haveibeenpwned", "dehashed", "otx", "-x"]}
            }
        },
    )
    ctx.bins["theHarvester"] = BinResult(returncode=0, stdout=HARVEST.encode(), stderr=b"")
    r = await run_module(TheHarvester, ctx, DOM)
    argv = ctx.bin_calls[0]["argv"]
    assert argv[:5] == ["theHarvester", "-d", "example.com", "-b", "crtsh,otx"]
    assert not {"-c", "-n", "-r", "-t", "--screenshot", "-a", "-f"} & set(argv)
    assert any("haveibeenpwned" in log.message for log in r.logs)
    assert {"mail.example.com", "www.example.com", "dev.example.com"} <= r.values("domain")
    assert "attacker.net" not in r.values("domain")
    assert ("domain:dev.example.com", "ip:2001:db8::5") in r.rels("resolves_to")
    assert r.values("email") == {"info@example.com", "someone@gmail.com"}


async def test_theharvester_rejects_all_unsafe_sources():
    ctx = FakeContext(
        TheHarvester, settings={"modules": {"infra.theharvester": {"sources": "dehashed,intelx"}}}
    )
    with pytest.raises(ModuleError, match="no allowed sources"):
        await run_module(TheHarvester, ctx, DOM)
    assert not ctx.bin_calls
