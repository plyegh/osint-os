"""media.email_file: route, forged headers, attachments and hostile messages. All messages are synthetic."""

from __future__ import annotations

import base64
import hashlib
import time

import pytest
from conftest import FakeContext, run_module

from osint_os.core.entities import Entity
from osint_os.core.module import ModuleError
from osint_os.modules.media.document_text import TEXT_SUFFIXES
from osint_os.modules.media.email_file import EmailFile, analyse, html_text, parse_received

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
