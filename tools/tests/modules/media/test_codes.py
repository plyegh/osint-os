"""media.codes: payloads, what must never be kept, and real pictures."""
from __future__ import annotations

import json
import re
import struct
import zlib
from pathlib import Path

import pytest
from conftest import FakeContext, run_module
from real_tools import RealContext, need

from osint_os.core.entities import Entity
from osint_os.core.module import BinResult, ModuleError
from osint_os.modules.media import _codes_tool
from osint_os.modules.media._notes import NOTES, REASONS, SECRETS
from osint_os.modules.media.codes import Codes, parse_tool, read_payload, secret_kind, visible

FIXTURES = Path(__file__).parent / "fixtures"
BTC = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"


def picture(path: Path) -> Entity:
    return Entity("image", path.name, attrs={"path": str(path)})


def png(w: int, h: int, rows: int) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"\0" * (w + 1) * rows)) + chunk(b"IEND", b""))


@pytest.mark.parametrize(("text", "kind", "items"), [
    ("https://example.org/menu?t=12", "url", [("url", "https://example.org/menu?t=12")]),
    ("www.example.com", "url", [("url", "https://www.example.com")]),
    ("mailto:a@example.org?subject=x", "email", [("email", "a@example.org")]),
    ("tel:+82-10-1234-5678", "phone", [("phone", "+82-10-1234-5678")]),
    ("SMSTO:+442079460958:hello", "message", [("phone", "+442079460958")]),
    ("geo:37.5665,126.978?z=3", "geo", [("geo", "37.5665,126.978")]),
    (f"bitcoin:{BTC}?amount=0.1", "crypto", [("crypto_address", BTC)]),
    (BTC, "crypto", [("crypto_address", BTC)]),
    ("BEGIN:VCARD\r\nFN:J\r\nTEL;TYPE=CELL:+82 10-1234\r\n -5678\r\nitem1.EMAIL:j@example.org\r\nEND:VCARD",
     "contact", [("phone", "+82 10-1234-5678"), ("email", "j@example.org")]),
    ("MECARD:N:Doe;TEL:+442079460958;URL:https\\://example.org;;", "contact",
     [("phone", "+442079460958"), ("url", "https://example.org")]),
    ("Visit https://a.example.org/b now", "text", [("url", "https://a.example.org/b")]),
    ("M1DOE/JANE", "text", []),
])
def test_payload(text, kind, items):
    got = read_payload(text, "QR")
    assert (got[0], got[2]) == (kind, items)


@pytest.mark.parametrize(("text", "kind"), [
    ("otpauth://totp/A?secret=JBSWY3DPEHPK3PXP", "two_factor"),
    ("otpauth-migration://offline?data=JBSWY3DP", "two_factor"),
    ("scan: otpauth://totp/A?secret=JBSWY3DPEHPK3PXP", "two_factor"),
    ("5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ", "private_key"),
    ("-----BEGIN OPENSSH PRIVATE KEY-----\nabc", "private_key"),
    ("abandon " * 11 + "about", "recovery_phrase"),
    ("ab" * 32, "possible_key"),
    ("https://example.org/?t=eyJhbGciOiJI.eyJzdWIiOiIx.abc", "token"),
    ("LPA:1$smdp.example$CODE", "esim"),
    ("tg://login?token=abc", "login"),
    ("HC1:6BF+70790T9WJWG.FKY", "health"),
    ("@\n\x1e\rANSI 636014090002DL", "id_document"),
])
def test_secrets_are_named_only(text, kind):
    assert read_payload(text, "QR") == (kind, {"withheld": True}, [])
    assert kind in SECRETS


def test_ordinary_text_is_no_secret():
    for s in ("https://example.org/" + "kab" * 17, "the quick brown fox", "4006381333931", BTC, ""):
        assert secret_kind(s) is None


def test_wifi_keeps_the_name_only():
    kind, keep, items = read_payload("WIFI:T:WPA;S:Cafe\\;Net;P:hunter2;H:true;;", "QR")
    assert (kind, keep, items) == ("wifi", {"network": "Cafe;Net", "security": "WPA"}, [])
    assert "hunter2" not in str(read_payload("wifi:P:hunter2;S:x;;", "QR"))


def test_hostile_text():
    assert visible("a\u202eb\x07\u200b\U000e0041\r\nc") == "a\\u202eb\\u0007\\u200b\\U000e0041\nc"
    kind, keep, items = read_payload("https://bob:hunter2@example.org/\u202egnp.exe", "QR")
    assert kind == "url" and "hunter2" not in str(keep)
    assert Entity(*items[0]).value == "https://example.org/%E2%80%AEgnp.exe"
    assert "1234568" not in str(read_payload("id 900101-1234568", "QR"))
    assert read_payload("4006381333931", "EAN-13")[1] == {"text": "4006381333931"}
    for s in ("MECARD:" + "\\" * 4000, "BEGIN:VCARD\n" + "TEL:" * 1000, ";" * 4096, "a " * 2048, "%" * 4096,
              "WIFI:" + "S:" * 2000, "_wallet:" * 500, "1@" + "A" * 4000):
        read_payload(s, "QR")


def test_answer_of_the_tool_is_checked():
    for bad in (b"", b"[]", b"{}", b'{"codes": 1}', b"[" * 100_000):
        with pytest.raises(ModuleError):
            parse_tool(bad)
    code = {"format": "QRCode", "text": "x"}
    got = parse_tool(json.dumps({"codes": [1, {"text": 5}, code] + [code] * 60}).encode())
    assert got == ([code] * 48, True)


async def test_module_offline(tmp_path):
    p = tmp_path / "a.jpg"
    p.write_bytes(b"\x89PNG\r\n\x1a\nxxxxxxxxxx")          # wrong extension: the content counts
    ctx = FakeContext(Codes)
    ctx.bins["ffmpeg"] = BinResult(0, b"P5 1 1 255\nx", b"")
    ctx.bins["osint-codes"] = BinResult(0, json.dumps({"more": True, "codes": [
        {"format": "QRCode", "text": "otpauth://totp/x?secret=SECRETKEY"},
        {"format": "QRCode", "text": "https://example.org/\u202ea", "cut": True},
        {"format": "Aztec", "text": "", "binary": True, "size": 12}]}).encode(), b"")
    r = await run_module(Codes, ctx, picture(p))
    argv = ctx.bin_calls[0]["argv"]
    assert argv[argv.index("-f") + 1] == "png_pipe" and argv.index("-max_pixels") < argv.index("-i")
    assert all(c["network"] is False for c in ctx.bin_calls)
    assert {x.code for x in r.logs} == {"code_secret", "code_hidden", "code_cut", "codes_more"}
    assert [c["kind"] for c in r.get("image", "a.jpg").attrs["codes"]] == ["two_factor", "url", "binary"]
    assert r.values("url") == {"https://example.org/%E2%80%AEa"}
    assert "SECRETKEY" not in str(r.findings) and not any(b"SECRETKEY" in e for e in ctx.evidence.values())


async def test_not_a_picture_is_no_error(tmp_path):
    for name, data, code in (("a.pdf", b"%PDF-1.7", "picture_unsupported"),
                             ("a.png", b"", "picture_unsupported"),
                             ("a.heic", b"\0\0\0\x18ftypheic", "picture_heic")):
        p = tmp_path / name
        p.write_bytes(data)
        r = await run_module(Codes, FakeContext(Codes), picture(p))
        assert [x.code for x in r.findings] == [code]


def test_tool_refuses_what_is_not_the_promised_picture(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    for data in (b"", b"P6 1 1 255\nabc", b"P5 0 0 255\n", b"P5 99999 99999 255\n", b"P5 10 10 255\nabc"):
        Path("x").write_bytes(data)
        with pytest.raises(_codes_tool.Refused):
            _codes_tool.load("x")
    for args in ([], ["-x"], ["../x"], ["a", "b"]):
        assert _codes_tool.main(["shim", "osint-codes", *args]) == 2
    assert "usage" in capsys.readouterr().err


def test_every_note_has_both_languages():
    for table in (NOTES, SECRETS, REASONS):
        for en, ko in table.values():
            assert en.isascii() and any("가" <= c <= "힣" for c in ko)
    for en, ko in NOTES.values():
        assert sorted(re.findall(r"\{\w+\}", en)) == sorted(re.findall(r"\{\w+\}", ko))


async def test_real_picture():
    need("ffmpeg", "osint-codes")
    ctx = RealContext(Codes)
    r = await run_module(Codes, ctx, picture(FIXTURES / "codes.png"))
    codes = {(c["format"], c["kind"], c.get("text") or c.get("network")) for c in
             r.get("image", "codes.png").attrs["codes"]}
    assert codes == {("QR", "url", "https://example.org/menu?t=12"), ("QR", "wifi", "Cafe;Net"),
                     ("QR", "two_factor", None), ("Data Matrix", "text", "Lot 42 / example"),
                     ("Aztec", "text", "M1DOE/JANE"), ("PDF417", "text", "PDF417 plain text sample"),
                     ("EAN-13", "product", "4006381333931")}
    kept = str(r.findings) + str(ctx.evidence)
    assert "hunter2" not in kept and "JBSW" not in kept


async def test_real_hostile_pictures(tmp_path):
    need("ffmpeg")
    good = (FIXTURES / "codes.png").read_bytes()
    for name, data in {"dims.png": png(60000, 60000, 1), "bomb.png": png(20000, 20000, 2000),
                       "cut.jpg": b"\xff\xd8\xff\xe0", "cut.gif": b"GIF89a\xff\xff\xff\xff\0\0\0;",
                       "bad.tiff": b"II*\0" + good[:300],
                       "bad.webp": b"RIFF\x10\0\0\0WEBPVP8L" + good[:40]}.items():
        p = tmp_path / name
        p.write_bytes(data)
        with pytest.raises(ModuleError, match="cannot be decoded") as e:
            await run_module(Codes, RealContext(Codes), picture(p))
        assert e.value.code == "bad_input"
