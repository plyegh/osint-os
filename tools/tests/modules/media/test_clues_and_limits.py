"""_textscan clue types, OCR picture limits, phone country and the time taken from EXIF."""

from __future__ import annotations

import json
import struct
import time

import pytest
from conftest import FakeContext, run_module

from osint_os.core.entities import Entity
from osint_os.core.module import BinResult, ModuleError
from osint_os.modules.media import _textscan as ts
from osint_os.modules.media.exif import Exif, _taken
from osint_os.modules.media.ocr import MAX_EDGE, MAX_PIXELS_FIXED, Ocr, fixed_size
from osint_os.modules.media.sun import SunPosition
from osint_os.modules.person.phone import PhoneNumber

BTC = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
ETH = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"


def _hits(text: str) -> set[tuple[str, str]]:
    return set(ts.candidates(text))


def test_new_clue_types():
    got = _hits(f"서버 203.0.113.7 (mail.example.co.kr) 연락처 010-1234-5678, 02-345-6789\n"
                f"위치 37.566500, 126.978000 지갑 {BTC} {ETH} ns 2001:db8::1 48°51'30\"N 2°17'40\"E")
    assert {("ip", "203.0.113.7"), ("ip", "2001:db8::1"), ("domain", "mail.example.co.kr"),
            ("phone", "+821012345678"), ("phone", "+8223456789"), ("geo", "37.566500,126.978000"),
            ("crypto_address", BTC), ("crypto_address", ETH), ("geo", "48.858333,2.294444")} == got


@pytest.mark.parametrize("text", [
    "version 6.1.2.35", "3.2.1.4 Scope of work", "10.0.0.0/24", "127.0.0.1", "0.1.2.3", "999.1.1.1",
    "see report.pdf and main.py", "e.g. this.is a typo", "log.in here", "1.2345,2.3456,3.4567",
    "price 1,234.56", BTC[:-1] + "5", ETH.replace("5aA", "5aa"), "2024-01-02 2024-1234-5678",
    "order 010-1234-56789", "ISBN 978-0-306-40615-7", "12:34:56"])
def test_no_false_hits(text):
    assert not _hits(text)


def test_unseparated_korean_number_needs_hangul():
    assert not _hits("id 01012345678")
    assert _hits("전화 01012345678") == {("phone", "+821012345678")}


def test_new_patterns_are_linear_on_hostile_text():
    for s in ("1." * 500_000, "2001:" * 200_000, "1.23456," * 120_000, "1°2'3\"" * 160_000,
              "0x" + "a" * 999_998, "bc1" + "q" * 999_997, ("1" * 34 + " ") * 28_000, "가010-" * 160_000,
              "a-" * 500_000, "https://" + ")" * 1_000_000, "https://a.b/" + "(" * 900 + ")" * 900_000):
        start = time.monotonic()
        list(ts.candidates(s))
        assert time.monotonic() - start < 5, s[:20]


# ------------------------------------------------------------------ OCR limits
def _gif(w: int, h: int) -> bytes:
    return b"GIF89a" + struct.pack("<HH", w, h) + b"\0\0\0" + b"\x2c" + struct.pack("<HHHH", 0, 0, w, h) \
        + b"\0\x02\x01\0\0" + b"\x3b"


def _tiff(w: int, h: int, order: str = "<") -> bytes:
    head = (b"II*\0" if order == "<" else b"MM\0*") + struct.pack(order + "I", 8)
    tags = b"".join(struct.pack(order + "HHII", tag, 4, 1, v) for tag, v in ((256, w), (257, h)))
    return head + struct.pack(order + "H", 2) + tags + struct.pack(order + "I", 0)


def test_fixed_size():
    assert fixed_size(_gif(640, 480)) == (640, 480)
    for order in "<>":
        assert fixed_size(_tiff(1000, 2000, order)) == (1000, 2000)
    loop = _tiff(10, 10)[:-4] + struct.pack("<I", 8)     # the next page is this page
    fixed_size(loop)
    for bad in (b"", b"GIF89a", b"II*\0", b"II*\0\xff\xff\xff\xff", b"BM", b"RIFF1234WEBP", b"\0" * 5000):
        assert fixed_size(bad) is None


@pytest.mark.parametrize(("name", "data"), [
    ("bomb.gif", _gif(65000, 65000)), ("bomb.tif", _tiff(100_000, 100_000)), ("junk.tif", b"II*\0junk")])
async def test_ocr_refuses_pixel_bombs(tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    ctx = FakeContext(Ocr)
    ctx.bins["tesseract"] = BinResult(0, b"List of available languages (1):\neng\n", b"")
    e = Entity("image", name)
    e.attrs["path"] = str(p)
    with pytest.raises(ModuleError) as err:
        await run_module(Ocr, ctx, e)
    assert err.value.code == "bad_input"
    assert all("--list-langs" in c["argv"] for c in ctx.bin_calls)     # the picture reached no decoder
    assert MAX_EDGE == 4000 and MAX_PIXELS_FIXED < 65000 ** 2


async def test_ocr_keeps_the_first_pass_when_the_second_times_out(tmp_path):
    p = tmp_path / "x.png"
    p.write_bytes(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR" + struct.pack(">II", 1500, 1500) + b"\0" * 9)
    ctx = FakeContext(Ocr)

    def tesseract(argv, *_a, **_k):
        if "--list-langs" in argv:
            return BinResult(0, b"List of available languages (1):\neng\n", b"")
        if "11" in argv:
            return BinResult(-9, b"", b"", timed_out=True)
        return BinResult(0, b"h\n5\t1\t1\t1\t1\t1\t0\t0\t9\t9\t96\t07/12/2024\n", b"")
    ctx.bins["tesseract"] = tesseract
    e = Entity("image", "x.png")
    e.attrs["path"] = str(p)
    r = await run_module(Ocr, ctx, e)
    assert r.get("image", "x.png").attrs["dates"] == ["07/12/2024"]
    assert any("second pass" in x.message for x in r.logs)


# ------------------------------------------------------------------ phone country
async def _phone(value, options=None, modules=None):
    ctx = FakeContext(PhoneNumber, settings={"options": options or {}, "modules": modules or {}})
    return await run_module(PhoneNumber, ctx, Entity("phone", value))


async def test_phone_country_order(monkeypatch):
    for k in ("LC_ALL", "LC_MESSAGES"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("LANG", "ko_KR.UTF-8")
    assert "+821012345678" in (await _phone("010-1234-5678")).values("phone")
    assert "+441012345678" in (await _phone("010-1234-5678", {"phone_country": "gb"})).values("phone")
    cfg = {"person.phone": {"default_calling_code": "49"}}
    assert "+491012345678" in (await _phone("010-1234-5678", modules=cfg)).values("phone")
    assert "+14155552671" in (await _phone("+1 415 555 2671", {"phone_country": "KR"})).values("phone")
    with pytest.raises(ModuleError, match="unknown country") as err:
        await _phone("010-1234-5678", {"phone_country": "XX"})
    assert err.value.code == "bad_input"
    monkeypatch.setenv("LANG", "en_US.UTF-8")
    r = await _phone("010-1234-5678")
    assert r.values("phone") == {"01012345678"}
    assert "country is not known" in r.get("phone", "01012345678").attrs["phone"]["reason"]


def test_exif_time_with_and_without_a_zone():
    day = "2024:06:01 12:00:00"
    assert _taken({"DateTimeOriginal": day, "OffsetTimeOriginal": "+09:00"}) == {"time": f"{day}+09:00"}
    assert _taken({"DateTimeOriginal": f"{day}+09:00"}) == {"time": f"{day}+09:00"}
    assert _taken({"DateTimeOriginal": day}) == _taken({"DateTimeOriginal": day, "OffsetTimeOriginal": "x"}) \
        == {"taken": day}
    for none in ("0000:00:00 00:00:00", "    :  :  ", 5, None):
        assert _taken({"DateTimeOriginal": none}) == {}


async def test_photo_without_a_zone_gets_the_sun_of_its_date(tmp_path):
    (tmp_path / "a.jpg").write_bytes(b"x")
    ctx = FakeContext(Exif)
    ctx.bins["exiftool"] = BinResult(0, json.dumps([{
        "Composite:GPSLatitude": 37.5, "Composite:GPSLongitude": 127.0,
        "EXIF:DateTimeOriginal": "2024:06:01 23:50:00"}]).encode(), b"")
    r = await run_module(Exif, ctx, Entity("image", "a.jpg", attrs={"path": str(tmp_path / "a.jpg")}))
    place = next(e for e in r.entities if e.type == "geo")
    assert place.attrs["taken"] == "2024:06:01 23:50:00" and "time" not in place.attrs
    got = await run_module(SunPosition, FakeContext(SunPosition), place)
    sun = got.entities[0].attrs["sun"]
    assert (sun["date"], sun["time_from"]) == ("2024-06-01", "taken") and "at" not in sun
    assert [x.code for x in got.logs] == ["sun_date_only"]
    place.attrs["gps_time"] = "2024:06:01 14:50:00Z"        # exact, so it comes first
    got = await run_module(SunPosition, FakeContext(SunPosition), place)
    assert got.entities[0].attrs["sun"]["time_from"] == "gps_time"


@pytest.mark.parametrize("text", [
    "2026년 11월 28일", "2026년11월28일", "26년 11월 28일", "2026.11.28", "2026. 11. 28",
    "2026/11/28", "2026-11-28",
    "11월 28일", "2월 29일"])
def test_korean_dates_stay_as_written(text: str) -> None:
    assert ts.dates(f"실종일은 {text} 오후 6시예요") == [text]


@pytest.mark.parametrize("text", [
    "v2026.11.28", "버전 2026.11.28", "2026.11.28.1", "192.168.11.28", "2,026.11.28원", "010-2026-1128",
    "02-2026-1128", "2026.13.40",
    "2월 30일", "13월 1일", "3월 5일간", "12-34-5678", "1,999. 10. 20", "2026.11.2800"])
def test_no_date_in_other_numbers(text: str) -> None:
    assert ts.dates(f"값: {text} 끝") == []


def test_fields_with_korean_labels_and_colons() -> None:
    got = ts.fields("성명：한가람\n이름:한도윤\n성 별 ： 여\n오전 10:30\n오전 10：30\n홈페이지://x")
    assert got == {"성명": "한가람", "이름": "한도윤", "성별": "여"}


def test_a_password_is_no_address():
    got = _hits("https://kim:hunter2pass@a.example.com/x kim:hunter2@b.example.com ftp://x:p@ss@c.example.com\n"
                "Email:kim@d.example.com https://e.example.com/kim@f.example.com")
    assert {v for t, v in got if t == "email"} == {"kim@d.example.com", "kim@f.example.com"}


@pytest.mark.parametrize(("written", "e164", "line"), [
    ("15880000", "+8215880000", "nationwide service"), ("16600000", "+8216600000", "nationwide service"),
    ("18000000", "+8218000000", "nationwide service"), ("020000000", "+8220000000", "Seoul"),
    ("0310000000", "+82310000000", "outside Seoul"), ("07000000000", "+827000000000", "070"),
    ("0800000000", "+82800000000", "080"), ("050300000000", "+8250300000000", "050x"),
])
async def test_korean_numbers(monkeypatch, written, e164, line):
    r = await _phone(written, {"phone_country": "KR"})
    got = r.get("phone", e164).attrs["phone"]
    assert got["valid"] is True and got["countries"] == ["KR"] and line in got["line_type"]
    for k in ("LC_ALL", "LC_MESSAGES"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("LANG", "ko_KR.UTF-8")
    assert e164 in (await _phone(written)).values("phone")
    monkeypatch.setenv("LANG", "en_US.UTF-8")
    assert (await _phone(written)).values("phone") == {written}


@pytest.mark.parametrize("value", ["00000000", "00000000000"])
async def test_a_number_of_a_template_has_no_country_prefix(value):
    r = await _phone(value, {"phone_country": "KR"})
    got = r.get("phone", value).attrs["phone"]
    assert got["valid"] is False and "input_format" not in got and "000" in got["reason"]
    assert r.values("phone") == {value}
