"""media.codes: payloads, what must never be kept, and real pictures."""
# ruff: noqa: E501 - tables of payloads
from __future__ import annotations

import hashlib
import json
import re
import struct
import unicodedata
import zlib
from pathlib import Path

import pytest
from conftest import FakeContext, run_module
from real_tools import RealContext, need

from osint_os.core.entities import Entity
from osint_os.core.module import BinResult, ModuleError
from osint_os.modules.media import _codes_tool
from osint_os.modules.media._notes import NOTES, REASONS, SECRETS
from osint_os.modules.media._secrets import secret_kind, without_secrets
from osint_os.modules.media.codes import Codes, parse_tool, read_payload, visible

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


SEED = "legal winner thank year wave sausage worth useful legal winner thank yellow"
KOREAN = "가격 가끔 가난 가능 가득 가르침 가뭄 가방 가상 가슴 가운데 가을"
HEX = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
WIF = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ"
SECRET_PAYLOADS = [
    ("[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.0.0.1/32", "private_key"),
    ("[Peer]\nPresharedKey=yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "private_key"),
    (SEED.upper(), "recovery_phrase"), (SEED.title(), "recovery_phrase"),
    (SEED.replace(" ", ", "), "recovery_phrase"), (SEED.replace(" ", "%20"), "recovery_phrase"),
    ("\n".join(f"{i}. {w}" for i, w in enumerate(SEED.split(), 1)), "recovery_phrase"),
    (" ".join(f"{i}) {w}" for i, w in enumerate(KOREAN.split(), 1)), "recovery_phrase"),
    ("seed: " + SEED, "recovery_phrase"), (KOREAN, "recovery_phrase"),
    (unicodedata.normalize("NFD", KOREAN), "recovery_phrase"), ("\u200b".join(SEED), "recovery_phrase"),
    ("My wallet, keep it safe! " + SEED + ". Do not lose it.", "recovery_phrase"),
    (json.dumps({"mnemonic": SEED}), "recovery_phrase"), (json.dumps(KOREAN.split()), "recovery_phrase"),
    (" ".join(w[:4] for w in SEED.split()), "recovery_phrase"),
    ("ábaco abdomen abeja abierto abogado abono aborto abrazo abrir abuelo abuso acabar", "recovery_phrase"),
    ("あいこくしん あいさつ あいだ あおぞら あかちゃん あきる あけがた あける あこがれる あさい あさひ あしあと", "recovery_phrase"),
    ("的 一 是 在 不 了 有 和 人 这 中 大", "recovery_phrase"),
    ("ur:crypto-seed/oeadgdaxbtjkvsfl", "private_key"), ("UR:CRYPTO-HDKEY/1-2/LPADAO", "private_key"),
    ("bitcoin:" + WIF, "private_key"), ("key is " + WIF + " ok", "private_key"),
    ("ethereum:0x" + HEX, "possible_key"),
    ("ss://YWVzLTI1Ni1nY206aHVudGVyMg==@1.2.3.4:8388#x", "password"),
    ("vless://b831381d-6324-4d53-ad4f-8cda48b30811@host:443?security=tls#x", "password"),
    ("vmess://eyJhZGQiOiIxLjIuMy40In0=", "password"), ("trojan://hunter2@example.org:443", "password"),
    ("https://x.example/qr?data=otpauth%3A%2F%2Ftotp%2FA%3Fsecret%3DJBSWY3DPEHPK3PXP", "two_factor"),
    ("otpauth%25253A%25252F%25252Ftotp%25252FA", "two_factor"),
    ("ｏｔｐａｕｔｈ：//totp/A?secret=JBSWY3DP", "two_factor"), ("OTPAUTH://TOTP/A", "two_factor"),
    ("b3RwYXV0aDovL3RvdHAvQT9zZWNyZXQ9SkJTV1kzRFBFSFBLM1BYUA==", "two_factor"),
    ("ftp://bob:hunter2@example.org/", "password"), ("see https://bob:hunter2@example.org/x", "password"),
    ("https://bob:hun/ter2@example.org/x", "password"), ("bob:hunter2@example.org", "password"),
    ("sip:bob:hunter2@example.org", "password"), ("https://%62ob%3Ahunter2%40example.org/", "password"),
    ("Wi-Fi password: hunter2", "password"), ("비밀번호는 hunter2 입니다", "password"), ("비번:1234", "password"),
    ('{"user":"bob","password":"hunter2"}', "password"),
    ("https://us02web.zoom.us/j/123456789?pwd=hunter2hunter2", "password"),
    ("2@abcDEFghijklmnopqrstuvwxyz0123456789,xx,yy", "login"),
    ("https://wa.me/settings/linked_devices#2@abcDEFghijklmnopqrstuvwxyz0123,xx", "login"),
    ("sgnl://linkdevice?uuid=a&pub_key=b", "login"), ("https://line.me/R/au/lgn/sq/abc", "login"),
    ("https://example.org/qr/login?id=1", "login"), ("https://login.weixin.qq.com/l/abc", "login"),
    ("wc:7f6e504bfad60b485450578e05678ed3e8e8c4751d3c6160be17160d63ec90f9@2?relay-protocol=irn", "login"),
    ("https://ex.org/reset?token=abcdefgh12345678", "token"), ("AKIAIOSFODNN7EXAMPLE", "token"),
    ("ghp_abcdefghijklmnopqrstuvwxyz0123456789", "token"), ("Authorization: Bearer abcdef0123456789abcdef", "token"),
    ("123456789:AAabcdefghijklmnopqrstuvwxyz0123456", "token"), ('{"api_key": "abcdef123"}', "private_key"),
    ("b3BlbnNzaC1rZXktdjEAAAAABG5vbmU", "private_key"), ("PuTTY-User-Key-File-3: ssh-ed25519", "private_key"),
    ("DPP:C:81/1;M:5254005828e5;K:MDkwEwYHKoZIzj0CAQ;;", "pairing"), ("MT:Y.K9042C00KA0648G00", "pairing"),
    ("111111-222222-333333-444444-555555-666666-777777-888888", "possible_key"),
    ("[" + ", ".join(["17"] * 64) + "]", "possible_key"), ("%" + "25" * 400 + "41", "possible_key"),
    ("P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<\nL898902C36UTO7408122F1204159ZE184226B<<<<<10", "id_document"),
]


@pytest.mark.parametrize(("text", "kind"), SECRET_PAYLOADS)
def test_nothing_of_a_secret_is_kept(text, kind):
    for form in (text, "\ufeff" + text, "\u200e" + text + "\n"):
        assert read_payload(form, "QR") == (kind, {"withheld": True}, [])
    assert kind in SECRETS


@pytest.mark.parametrize("text", [
    "https://example.org/menu?t=12", "https://www.google.com/maps/@37.5665,126.978,15z", "https://medium.com/@user/a-b-c",
    "https://example.org:8080/@user", "https://t.me/+AbCdEfGhIjKl", "https://wa.me/821012345678?text=hi",
    "https://line.me/ti/p/~name", "https://example.org/sk-hynix-semiconductor-results-2026", "https://x.app.link/AbCd12",
    "https://etherscan.io/tx/0x" + HEX, "https://news.example.kr/a?sid=101&oid=001&aid=0012345678",
    "https://ko.wikipedia.org/wiki/%EC%84%9C%EC%9A%B8", "Free WiFi: ask the staff", "Email:kim@example.org",
    "문의:kim@example.org", "BEGIN:VCARD\nVERSION:3.0\nN:Kim;Min\nTEL:010-1234-5678\nEMAIL;TYPE=WORK:kim@example.org\nEND:VCARD",
    "MECARD:N:Kim,Min;TEL:01012345678;EMAIL:kim@example.org;;", "MATMSG:TO:kim@example.org;SUB:Hi;BODY:Hello;;",
    "BEGIN:VEVENT\nSUMMARY:Concert\nDTSTART:20261231T190000Z\nLOCATION:Seoul\nEND:VEVENT",
    "M1KIM/MINSU           EABC123 ICNLHRKE 0907 123Y012A0045 100", "TICKET-2026-000123", "Meeting 10:30@Cafe",
    "123e4567-e89b-12d3-a456-426614174000", "sip:alice@example.org", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE bob",
    "00020101021126360014A0000000041010011012345678905204581253034105802KR5905CAFE66005SEOUL6304ABCD",
    "BCD\n002\n1\nSCT\n\nRed Cross\nBE72000000001616\nEUR1\n\n\nDonation", "upi://pay?pa=shop@bank&pn=Shop&am=10",
    "lnbc20u1p3y0x3hpp5743k2g0fsqqxj7n8qzuhns5gmkk4djeejk3wkp64ppevgekvc0jsdqcve5kzar2v9nr5gpqd4hkuetesp5ez2g297jduwc20t",
    "ethereum:0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed?value=1", "bitcoin:" + BTC,
    "이번 주 토요일 오후 두 시에 광장 앞에서 무료 공연이 열리니 많은 관심 부탁드립니다",
    "비밀번호를 잊으셨나요? 안내 데스크로 오세요", "가방은 가운데 보관함에 넣고 가을 전시를 보러 오세요. 문의는 안내 데스크로 하세요.",
    "Please keep the door closed and wash your hands before you enter the kitchen today",
    "We open daily from nine to six except Monday and on public holidays in winter", "1Z999AA10123456784",
])
def test_harmless_payloads_are_kept(text):
    got = read_payload(text, "QR")
    assert not got[1].get("withheld") and got[1]["text"] == visible(text)


def test_word_lists_are_the_pinned_ones():
    root = Path(_codes_tool.__file__).with_name("bip39")
    for name, sha in json.loads((root / "source.json").read_text())["files"].items():
        data = (root / name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == sha and len(data.split()) == 2048


def test_wifi_in_other_forms():
    for s in ("\ufeffWIFI:T:WPA;S:Cafe;P:hunter2;;", "Guest WIFI:T:WPA;S:Cafe;P:hunter2;;",
              "https://qr.example/#WIFI:T:WPA;S:Cafe;P:hunter2;;", "WIFI%3AT%3AWPA%3BS%3ACafe%3BP%3Ahunter2%3B%3B",
              "ＷＩＦＩ:T:WPA;S:Cafe;P:hunter2;;"):
        assert read_payload(s, "QR") == ("wifi", {"network": "Cafe", "security": "WPA"}, [])
    for s in ("WIFI:P:a;S:hunter2;S:Cafe;;", "WIFI:S:x;T:hunter2;P:hunter2;;", "WIFI:T:WPA;P:hunter2"):
        assert "hunter2" not in str(read_payload(s, "QR"))


def test_text_of_a_picture_without_its_secrets():
    text, kinds = without_secrets("Cafe Blue\nWi-Fi password: hunter2\nOpen 9 to 18", "[-]")
    assert (text, kinds) == ("Cafe Blue\n[-]\nOpen 9 to 18", ["password"])
    text, kinds = without_secrets("Backup\n" + "\n".join(SEED.split()), "[-]")
    assert (text, kinds) == ("[-]", ["recovery_phrase"])
    sign = "HARBOUR CAFE coffee tea cake bread soup salad pizza pasta wine beer"
    assert without_secrets(sign, "[-]") == (sign, [])


async def test_a_failure_does_not_repeat_the_code(tmp_path):
    p = tmp_path / "a.png"
    p.write_bytes(b"\x89PNG\r\n\x1a\nxxxxxxxxxx")
    for res in (BinResult(1, b'{"codes": [{"text": "hunter2', b""), BinResult(1, b"", b"Error: hunter2"),
                BinResult(0, b'{"codes": hunter2', b""), BinResult(0, b"", b"hunter2", timed_out=True)):
        ctx = FakeContext(Codes)
        ctx.bins["ffmpeg"], ctx.bins["osint-codes"] = BinResult(0, b"P5 1 1 255\nx", b""), res
        with pytest.raises(ModuleError) as e:
            await run_module(Codes, ctx, picture(p))
        assert "hunter2" not in str(e.value)


def test_ordinary_text_is_no_secret():
    for s in ("https://example.org/" + "kab" * 17, "the quick brown fox", "4006381333931", BTC, ""):
        assert secret_kind(s) is None


def test_wifi_keeps_the_name_only():
    kind, keep, items = read_payload("WIFI:T:WPA;S:Cafe\\;Net;P:hunter2;H:true;;", "QR")
    assert (kind, keep, items) == ("wifi", {"network": "Cafe;Net", "security": "WPA"}, [])
    assert "hunter2" not in str(read_payload("wifi:P:hunter2;S:x;;", "QR"))


def test_hostile_text():
    assert visible("a\u202eb\x07\u200b\U000e0041\r\nc") == "a\\u202eb\\u0007\\u200b\\U000e0041\nc"
    kind, keep, items = read_payload("https://example.org/\u202egnp.exe", "QR")
    assert kind == "url"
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


async def test_a_video_is_not_a_picture_and_nothing_is_said(tmp_path):
    p = tmp_path / "a.mp4"
    for data, said in ((b"\0\0\0\x18ftypisom" + b"\0" * 400, []), (b"\x1aE\xdf\xa3" + b"\0" * 400, []),
                       (b"%PDF-1.7", ["picture_unsupported"])):
        p.write_bytes(data)
        r = await run_module(Codes, FakeContext(Codes), picture(p))
        assert [x.code for x in r.logs] == said and not r.entities


async def test_real_hostile_pictures(tmp_path):
    need("ffmpeg")
    good = (FIXTURES / "codes.png").read_bytes()
    for name, data in {"dims.png": png(60000, 60000, 1), "bomb.png": png(20000, 20000, 2000),
                       "cut.jpg": b"\xff\xd8\xff\xe0", "cut.gif": b"GIF89a\xff\xff\xff\xff\0\0\0;",
                       "bad.tiff": b"II*\0" + good[:300],
                       "bad.webp": b"RIFF\x10\0\0\0WEBPVP8L" + good[:40]}.items():
        p = tmp_path / name
        p.write_bytes(data)
        if name == "dims.png":
            r = await run_module(Codes, RealContext(Codes), picture(p))
            assert [x.code for x in r.logs] == ["picture_too_big"] and "60000x60000" in r.logs[0].message
            continue
        with pytest.raises(ModuleError, match="cannot be decoded") as e:
            await run_module(Codes, RealContext(Codes), picture(p))
        assert e.value.code == "bad_input"
