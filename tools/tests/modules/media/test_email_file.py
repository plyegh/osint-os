"""media.email_file: route, forged headers, attachments and hostile messages. All messages are synthetic."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import threading
import time
from email.errors import HeaderParseError
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import FakeContext, run_module

from osint_os.core.entities import Entity
from osint_os.core.module import ModuleError
from osint_os.modules.media import email_file
from osint_os.modules.media.document_text import TEXT_SUFFIXES
from osint_os.modules.media.email_file import EmailFile, analyse, html_text, link_signs, parse_received

EXE = b"MZ not really a program"
MAIL = b"""\
Delivered-To: victim@example.net\r
Received: by 2002:a05:6402:1 with SMTP id abc; Tue, 22 Dec 2026 10:00:05 +0000 (UTC)\r
Received: from mail.sender.example (relay.sender.example. [203.0.113.99])\r
        by mx.example.net (Postfix) with ESMTPS id XYZ\r
        for <victim@example.net>; Tue, 22 Dec 2026 19:00:03 +0900 (KST)\r
Authentication-Results: mx.example.net; spf=fail (p=none) smtp.mailfrom=bank.example; dkim=none; dmarc=fail\r
Received: from trusted.bank.example ([8.8.4.4]) by mail.sender.example; Tue, 22 Dec 2026 09:00:00 +0000\r
Authentication-Results: mx.bank.example; spf=pass; dkim=pass\r
DKIM-Signature: v=1; a=rsa-sha256; d=bank.example; s=s1; bh=x; b=y\r
Return-Path: <bounce@sender.example>\r
From: "support@bank.example" <evil@sender.example>\r
Reply-To: collector@other.example\r
To: victim@example.net\r
Subject: =?utf-8?B?6rWt66+87J2A7ZaJ?=\r
Date: Tue, 22 Dec 2026 09:00:00 +0000\r
Message-ID: <1@sender.example>\r
MIME-Version: 1.0\r
Content-Type: multipart/mixed; boundary="B"\r
\r
--B\r
Content-Type: multipart/alternative; boundary="C"\r
\r
--C\r
Content-Type: text/plain; charset=utf-8\r
\r
Call +44 20 7946 0958\r
--C\r
Content-Type: text/html; charset=no-such-charset\r
\r
<style>a{}</style><p>Log on</p><a href="https://phish.example.org/l?a=1&amp;b=2">bank</a>\r
--C--\r
--B\r
Content-Type: application/pdf\r
Content-Disposition: attachment; filename*=utf-8''invoice%E2%80%AE.pdf.exe\r
Content-Transfer-Encoding: base64\r
\r
""" + base64.b64encode(EXE) + b"""\r
--B\r
Content-Type: message/rfc822\r
\r
From: inner@example.com\r
Subject: inner\r
\r
inner\r
--B--\r
"""


def _entity(tmp_path, data: bytes = MAIL, name: str = "m.eml") -> Entity:
    p = tmp_path / name
    p.write_bytes(data)
    e = Entity("file", name)
    e.attrs["path"] = str(p)
    return e


async def test_report(tmp_path):
    ctx = FakeContext(EmailFile)
    e = _entity(tmp_path)
    r = await run_module(EmailFile, ctx, e)
    mail = r.get("file", "m.eml").attrs["email"]
    assert mail["headers"]["Subject"] == "국민은행"
    hops = mail["hops"]
    assert [h["forgeable"] for h in hops] == [False, False, True]
    assert hops[1]["ip"] == "203.0.113.99" and hops[1]["by"] == "mx.example.net"
    assert hops[1]["time"] == "2026-12-22T10:00:03Z"
    real, forged = mail["auth_recorded"]
    assert real["results"] == {"spf": "fail", "dkim": "none", "dmarc": "fail"}
    assert real["same_server_as_trusted_hop"] and "same_server_as_trusted_hop" not in forged
    assert forged["forgeable"] and mail["dkim_signatures"][0] == {
        "domain": "bank.example", "selector": "s1", "forgeable": True}
    notes = " | ".join(mail["suspicious"])
    assert "shows support@bank.example but the address is evil@sender.example" in notes
    assert "Reply-To collector@other.example" in notes and "Return-Path" not in notes
    exe, inner = mail["attachments"]
    assert exe["name"] == "invoice.pdf.exe" and exe["sha256"] == hashlib.sha256(EXE).hexdigest()
    assert exe["size"] == len(EXE) and len(exe["flags"]) == 3
    assert inner["type"] == "message/rfc822" and "sha256" not in inner
    assert "inner" not in mail["text"] and "a{}" not in mail["text"]
    assert "https://phish.example.org/l?a=1&b=2" in r.values("url")
    assert r.values("ip") == {"8.8.4.4"}        # 203.0.113.0/24 is a documentation range, not global
    assert "inner@example.com" not in r.values("email")
    assert (f"hash:{exe['sha256']}", e.id) in r.rels("derived_from")
    assert list(ctx.evidence.values()) == [MAIL.partition(b"\r\n\r\n")[0]]     # header block only
    assert not ctx.dns.calls and not ctx.bin_calls and not ctx.http.calls


async def test_trusted_hosts_setting(tmp_path):
    for hosts, want in ((["example.net"], [True, True, True]), (["mx.example.net"], [True, True, True])):
        # the first hop has no known server name, so the run of trusted servers is empty
        ctx = FakeContext(EmailFile, settings={"modules": {"media.email_file": {"trusted_hosts": hosts}}})
        r = await run_module(EmailFile, ctx, _entity(tmp_path))
        assert [h["forgeable"] for h in r.get("file", "m.eml").attrs["email"]["hops"]] == want
    data = MAIL.replace(b"by 2002:a05:6402:1", b"by in.example.net")
    got = analyse(data, ["example.net"])
    assert [h["forgeable"] for h in got["hops"]] == [False, False, True]


def test_received_forms():
    h = parse_received("from [192.168.1.5] (helo=evil [5.6.7.8]) by mx.example.net with esmtpa (Exim 4) "
                       "id 1; Thu, 1 Jan 2026 00:00:00 -0000")
    assert h["ip"] == "5.6.7.8" and h["with"] == "esmtpa" and h["by"] == "mx.example.net"
    assert parse_received("from a (b [IPv6:2001:db8::1]) by c; junk")["ip"] == "2001:db8::1"
    assert parse_received("") == {} and parse_received(";;;") == {}


def test_no_received_line_means_nothing_is_trusted():
    got = analyse(b"Authentication-Results: x; spf=pass\nFrom: a@example.org\n\nhi", [])
    assert got["auth"][0]["forgeable"] and not got["hops"]


async def test_other_files(tmp_path):
    for name in ("m.msg", "m.txt"):
        ctx = FakeContext(EmailFile)
        r = await run_module(EmailFile, ctx, _entity(tmp_path, b"From: a@example.org\n\nx", name))
        assert not r.entities and not ctx.evidence and r.logs
    for data in (b"", b"\0" * 500, b"no headers here\n"):
        with pytest.raises(ModuleError) as err:
            await run_module(EmailFile, FakeContext(EmailFile), _entity(tmp_path, data))
        assert err.value.code == "bad_input"
    assert ".eml" not in TEXT_SUFFIXES


def _nested(n: int) -> bytes:
    return b"".join(b'Content-Type: multipart/mixed; boundary="b%d"\n\n--b%d\n' % (i, i) for i in range(n))


@pytest.mark.parametrize("data", [
    b"From: a@b.example\n" + _nested(50) + b"\n\nx",
    b"From: a@b.example\n" + _nested(1000) + b"\n\nx",
    b'From: a@b.example\nContent-Type: multipart/mixed; boundary="b"\n\n' + b"--b\n\n" * 100_000,
    b"a: b\n" * 1_000_000 + b"\nx",
    b"From: a@b.example\nboundary\nboundary\n\n" + b"\n" * 12_000_000,
    b"Content-Type: message/rfc822\n\n" * 5000,
    b"From: a@b.example\nContent-Type: " + b"(" * 1_000_000 + b"\n\nx",
])
def test_bombs_are_refused_quickly(data):
    start = time.monotonic()
    with pytest.raises(ModuleError) as err:
        analyse(data, [])
    assert err.value.code == "bad_input" and time.monotonic() - start < 10


@pytest.mark.parametrize("data", [
    b"From: " + b"(" * 1_000_000 + b"\n\nx",
    b"From: " + b"a@b.c," * 200_000 + b"\n\nx",
    b"From: " + b"<" * 1_000_000 + b"\n\nx",
    b"From: a@b.example\nSubject: " + b"=?utf-8?q?a?= " * 100_000 + b"\n\nx",
    b"From: a@b.example\nContent-Type: text/plain; " + b"a=b;" * 200_000 + b"\n\nx",
    b"Received: from " + b"(" * 1_000_000 + b"\nFrom: a@b.example\n\nx",
    b"Received: from a " + b"by " * 300_000 + b"\nFrom: a@b.example\n\nx",
    b"From: a@b.example\nDate: " + b"9" * 100_000 + b"\nReceived: x; " + b"9" * 100_000 + b"\n\nx",
    b"From: \xff\xfe\x00 <a@b.example>\nContent-Disposition: attachment; filename=\"\xff\"\n\nx",
    b"From: a@b.example\nContent-Type: text/plain; charset=\"\0\"\n\nx",
    b"From: a@b.example\nContent-Transfer-Encoding: base64\n\n!!!!",
    b"From: a@b.example\nContent-Type: text/html\n\n" + b"<script>" * 500_000,
    b"From: a@b.example\nContent-Type: text/html\n\n" + b"<" * 4_000_000,
    b"From: a@b.example\nContent-Type: text/html\n\n" + b"href=" * 800_000,
])
def test_hostile_headers_and_bodies_do_not_break_it(data):
    start = time.monotonic()
    analyse(data, [])
    assert time.monotonic() - start < 10


def test_repeated_from_header():
    got = analyse(b"From: a@example.org\nFrom: b@example.org\n\nx", [])
    assert "repeated header: From" in got["suspicious"]


def test_html_text():
    out = html_text("<script>x()</script>Hi &amp; <b>you</b><a HREF='https://a.example/?x=1&amp;y=2'>z</a>")
    assert "x()" not in out and "Hi & " in out and out.endswith("https://a.example/?x=1&y=2")


# ------------------------------------------------------------------ who really sent it (review H1)
def _codes(got: dict, *, weak: bool = True) -> set[str]:
    return {x["code"] for x in got["signs"] if weak or not x.get("weak")}


@pytest.mark.parametrize("header", [
    "help@bank.example <x@evil.example>",
    "Bank <help@bank.example> <x@evil.example>",
    '"Bank <help@bank.example>" <x@evil.example>',
    "=?utf-8?q?Bank_=3Chelp=40bank.example=3E?= <x@evil.example>",
    "=?utf-8?q?help=40bank=2Eexample?= <x@evil.example>",
    "x@evil.example (Bank help@bank.example)",
    "help@bank.example\u00a0<X@Evil.example>",
    '"Bank help@bank.example <x@evil.example>',
])
def test_a_decoy_in_the_from_name_does_not_hide_the_sender(header):
    got = analyse(f"From: {header}\nReply-To: x@evil.example\nReturn-Path: <b@evil.example>\n\nx".encode(),
                  [])
    assert got["addresses"]["From"] == ["x@evil.example"]
    assert "the From name shows help@bank.example but the address is x@evil.example" in got["suspicious"]
    shown = got["headers"]["From"].lower()
    assert "x@evil.example" in shown and "help@bank.example" in shown
    assert not _codes(got) & {"reply_to", "return_path", "from_missing", "from_many"}


@pytest.mark.parametrize("header,address", [
    ("Kim <kim@회사.한국>", "kim@xn--vf4b131b.xn--3e0b707e"),
    ("=?utf-8?B?6rmA?= <kim@example.org>", "kim@example.org"),
    ("O'Brien <o'b@example.org>", "o'b@example.org"),
    ("Dr. Kim <kim@example.org>", "kim@example.org"),
    ("kim@example.org <Kim@example.org>", "kim@example.org"),
])
def test_an_ordinary_from_header_is_not_suspicious(header, address):
    got = analyse(f"From: {header}\n\nx".encode(), [])
    assert got["addresses"]["From"] == [address] and not _codes(got, weak=False)


def test_two_senders_and_none():
    got = analyse(b"From: a@one.example, b@two.example\n\nx", [])
    assert got["addresses"]["From"] == ["a@one.example", "b@two.example"] and _codes(got) == {"from_many"}
    for data in (b"Subject: a\n\nx", b"From: <>\n\nx", b"From: nobody\n\nx"):
        assert _codes(analyse(data, []), weak=False) == {"from_missing"}


async def test_the_real_sender_becomes_the_entity(tmp_path):
    data = b'From: Bank <help@bank.example> <x@evil.example>\nTo: "V, A" <v@example.net>\n\nhi'
    r = await run_module(EmailFile, FakeContext(EmailFile), _entity(tmp_path, data))
    assert r.values("email") == {"x@evil.example", "v@example.net"}
    roles = {x.dst: x.attrs.get("role") for x in r.relations}
    assert roles == {"email:x@evil.example": "From", "email:v@example.net": "To"}


# ------------------------------------------------------------------ signs
def test_signs_of_a_phishing_mail():
    got = analyse(MAIL, [])
    assert _codes(got, weak=False) == {"from_decoy", "reply_to", "auth_failed"}
    assert {"code": "auth_failed", "shown": "dmarc=fail, spf=fail"} in got["signs"]


def test_newsletters_and_forwarded_mail_are_not_alarming():
    got = analyse(b"Received: from a (a [8.8.8.8]) by mx.example.net; Tue, 22 Dec 2026 10:00:05 +0000\n"
                  b"Authentication-Results: mx.example.net; spf=fail; dkim=pass; dmarc=pass\n"
                  b"Return-Path: <b@bounce.mailer.example>\nReply-To: help@shop.example\n"
                  b"From: Shop <news@mail.shop.example>\n\nx", [])
    assert _codes(got) == {"return_path", "reply_to"} and not _codes(got, weak=False)


def test_link_text_that_names_another_site():
    bad = link_signs('<a data-href="https://bank.example/" HREF="https://evil.example/x"><b>https://www.bank.example</b></a>')
    assert bad == [{"code": "link_text", "shown": "www.bank.example", "real": "evil.example"}]
    assert link_signs("<a href='&#104;ttps://evil.co.kr/'>shop.co.kr</a>")
    for fine in ('<a href="https://click.bank.example/r?x">www.bank.example</a>',
                 '<a href="https://files.example/1">report.pdf</a>',
                 '<a href="https://evil.example/">Log on</a>',
                 '<a href="https://www.shop.co.kr/">shop.co.kr</a>',
                 '<a href="mailto:a@b.example">b.example</a>'):
        assert link_signs(fine) == [], fine
    start = time.monotonic()
    for hostile in ("<a " * 330_000, "<a href=http://a.example/>" * 38_000,
                    "<a href=http://a.example/>a." * 35_000):
        link_signs(hostile)
    assert time.monotonic() - start < 10


# ------------------------------------------------------------------ time (review M1)
def test_long_content_headers_are_cut_and_reported():
    part = b"--b\nContent-Type: text/plain" + b";" * 16_000 + b"\n\nhi\n"
    data = b"From: a@b.example\nContent-Type: multipart/mixed; boundary=b\n\n" + part * 60 + b"--b--\n"
    start = time.monotonic()
    got = analyse(data, [])
    assert time.monotonic() - start < 20
    assert "long_header" in _codes(got, weak=False) and got["body"].count("hi") == 60


async def test_parser_process_is_killed_on_timeout(tmp_path, monkeypatch):
    def children() -> set[str]:
        task = Path(f"/proc/self/task/{threading.get_native_id()}/children")
        return {p for p in task.read_text().split()
                if b"email_file" in Path(f"/proc/{p}/cmdline").read_bytes()}
    monkeypatch.setattr(email_file, "PARSE_TIMEOUT", 0.05)
    with pytest.raises(ModuleError) as err:
        await run_module(EmailFile, FakeContext(EmailFile), _entity(tmp_path))
    assert err.value.code == "timeout" and not children()
    monkeypatch.setattr(email_file, "PARSE_TIMEOUT", 30)
    task = asyncio.create_task(run_module(EmailFile, FakeContext(EmailFile), _entity(tmp_path)))
    async with asyncio.timeout(10):
        while not children():
            await asyncio.sleep(0.005)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert not children()


# ------------------------------------------------------------------ identity numbers (review M3), M7
async def test_identity_numbers_stay_in_the_evidence_only(tmp_path):
    data = ("From: a@example.org\nSubject: 900101-1234567\nContent-Type: text/plain; charset=utf-8\n\n"
            "주민등록번호 900101-1234567 카드 4111-1111-1111-1111").encode()
    ctx = FakeContext(EmailFile)
    r = await run_module(EmailFile, ctx, _entity(tmp_path, data))
    seen = repr([(e.value, e.attrs) for e in r.entities]) + repr(r.logs) + repr(r.relations)
    assert "1234567" not in seen and "4111-1111" not in seen and "900101-*******" in seen
    assert b"900101-1234567" in next(iter(ctx.evidence.values()))


async def test_facts_about_one_mail_stay_on_the_relation(tmp_path):
    r = await run_module(EmailFile, FakeContext(EmailFile), _entity(tmp_path))
    ip = r.get("ip", "8.8.4.4")
    assert not {"role", "forgeable", "found_in"} & ip.attrs.keys()
    link = next(x for x in r.relations if x.dst == ip.id)
    assert link.attrs["role"] == "Received" and link.attrs["forgeable"] is True
    phone = next(x for x in r.relations if x.dst.startswith("phone:"))
    assert phone.attrs["found_in"] == "m.eml" and "found_in" not in r.get("phone", "+442079460958").attrs


# ------------------------------------------------------------------ 1.0.0 E2, E3
async def test_long_lists_are_kept_or_said(tmp_path, monkeypatch):
    to = ", ".join(f"r{i}@example.net" for i in range(300))
    part = b"--B\r\nContent-Type: image/png\r\nContent-Disposition: attachment; filename=%d.png\r\n\r\n%d\r\n"
    mail = (f"From: a@example.org\r\nTo: {to}\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n".encode()
            + b"--B\r\n\r\nhello\r\n" + b"".join(part % (i, i) for i in range(80)) + b"--B--\r\n")
    r = await run_module(EmailFile, FakeContext(EmailFile), _entity(tmp_path, mail))
    assert len(r.values("email")) == 301 and len(r.values("hash")) == 80
    assert not {"partial", "text_more"} & {x.code for x in r.logs}
    hops = b"Received: from a.example by b.example; Tue, 22 Dec 2026 10:00:05 +0000\r\n" * 60
    mail = hops + b"From: a@example.org\r\nTo: " + b"x@example.net, " * 2000 + b"\r\n\r\nhello"
    r = await run_module(EmailFile, FakeContext(EmailFile), _entity(tmp_path, mail))
    said = [x.message for x in r.logs if x.code == "text_more"]
    assert "characters of long headers" in said[0] and said[1].startswith("10 more mail servers on the way")
    assert "partial" in {x.code for x in r.logs}


def test_a_cut_header_holds_no_half_address():
    mail = b"From: a@example.org\r\nTo: " + b"someone@example.net, " * 2000 + b"\r\n\r\nhello"
    assert analyse(mail, [])["addresses"]["To"] == ["someone@example.net"]


def test_a_header_the_library_cannot_read_is_shown_as_it_stands(monkeypatch):
    def fail(*_a):
        raise HeaderParseError("Base64 decoding error")
    monkeypatch.setattr("email.headerregistry.HeaderRegistry.__call__", fail)
    got = analyse(b"From: Kim <kim@example.org>\r\nSubject: =?utf-8?B?QW5uA?=\r\n\r\nhello", [])
    assert got["headers"]["Subject"] == "=?utf-8?B?QW5uA?="
    assert got["addresses"]["From"] == ["kim@example.org"]


def test_an_error_of_the_parser_is_said_as_such(monkeypatch):
    out = io.StringIO()
    monkeypatch.setattr(email_file, "analyse", lambda *_a: {}["broken"])
    monkeypatch.setattr(email_file.resource, "setrlimit", lambda *_a: None)
    monkeypatch.setattr("sys.stdin", SimpleNamespace(buffer=io.BytesIO(MAIL)))
    monkeypatch.setattr("sys.stdout", out)
    email_file.worker(["[]"])
    assert json.loads(out.getvalue()) == {"error": "the message cannot be parsed (KeyError)",
                                          "code": "bad_input"}
