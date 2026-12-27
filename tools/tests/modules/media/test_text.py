"""media.document_text, media.ocr and the AI / file-type hints of media.exif."""
from __future__ import annotations

import json
import struct

import pytest
from conftest import FakeContext, run_module

from osint_os.core import cuts
from osint_os.core.entities import Entity
from osint_os.core.module import BinResult, ModuleError
from osint_os.core.report import note_text
from osint_os.modules.media import _textscan as ts
from osint_os.modules.media._notes import NOTES
from osint_os.modules.media.document_text import DocumentText, decode_text
from osint_os.modules.media.exif import Exif, ai_declaration, type_mismatch
from osint_os.modules.media.ocr import Ocr, image_size, parse_tsv


def _file_entity(path, type_="file") -> Entity:
    e = Entity(type_, str(path.name))
    e.attrs["path"] = str(path)
    return e


TEXT = """CASE FILE
Name: Jane Q. Example
DOB: 01/01/2006
Contact: jane@example.org, https://example.org/a?b=1). Call +44 20 7946 0958 or @jane_q
See: https://example.org/a?b=1
Last seen 7 December 2024\f"""


def test_textscan():
    assert ts.fields(TEXT)["Name"] == "Jane Q. Example" and ts.fields(TEXT)["DOB"] == "01/01/2006"
    assert ts.dates(TEXT) == ["01/01/2006", "7 December 2024"]
    got = set(ts.candidates(TEXT))
    assert {("email", "jane@example.org"), ("url", "https://example.org/a?b=1"),
            ("phone", "+44 20 7946 0958"), ("username", "jane_q")} == got
    assert ts.fields("This is a long sentence with a colon: here") == {}


def test_textscan_is_linear_on_hostile_text():
    for s in ("a" * 1_000_000, "a@" * 500_000, "a." * 500_000, "+1 " * 300_000, "A: " * 300_000,
              "@a" * 500_000):
        ts.fields(s)
        ts.dates(s)
        list(ts.candidates(s))


async def test_document_pdf(tmp_path):
    p = tmp_path / "CASE FILE.pdf"
    p.write_bytes(b"%PDF-1.7 fake")
    ctx = FakeContext(DocumentText)
    ctx.bins["pdftotext"] = BinResult(0, TEXT.encode(), b"")
    ent = _file_entity(p)
    r = await run_module(DocumentText, ctx, ent)
    call = ctx.bin_calls[0]
    assert call["network"] is False and call["workdir_files"] == {"input.pdf": p.read_bytes()}
    assert str(p) not in " ".join(call["argv"])
    a = r.get("file", "CASE FILE.pdf").attrs
    assert a["pages"] == 1 and a["fields"]["Name"] == "Jane Q. Example" and "path" not in a
    assert (ent.id, "email:jane@example.org") in r.rels("mentions")
    assert len(r.evidence) == 1


async def test_document_edges(tmp_path):
    pdf = tmp_path / "scan.pdf"
    pdf.write_bytes(b"%PDF-1.4")
    ctx = FakeContext(DocumentText)
    ctx.bins["pdftotext"] = BinResult(0, b"\f\f", b"")
    r = await run_module(DocumentText, ctx, _file_entity(pdf))
    assert not r.evidence and any("no text" in x.message for x in r.logs)
    ctx.bins["pdftotext"] = BinResult(1, b"", b"Syntax Error")
    with pytest.raises(ModuleError, match="Syntax Error"):
        await run_module(DocumentText, ctx, _file_entity(pdf))
    for name, data, runs in (("n.txt", "이름: 홍길동\n".encode(), True), ("n.txt", b"\0\1", False),
                             ("n.bin", b"x: y", False)):
        q = tmp_path / name
        q.write_bytes(data)
        c = FakeContext(DocumentText)
        r = await run_module(DocumentText, c, _file_entity(q))
        assert bool(r.evidence) is runs and not c.bin_calls
    assert decode_text("한글".encode("utf-16")) == "한글"


def _png(w: int, h: int) -> bytes:
    return b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", w, h) + b"\0" * 9


def _tsv(*rows: tuple[int, float, str]) -> bytes:
    head = "level\tpage\tblock\tpar\tline\tword\tl\tt\tw\th\tconf\ttext\n"
    return (head + "".join(f"5\t1\t1\t1\t{ln}\t1\t0\t0\t9\t9\t{c}\t{w}\n" for ln, c, w in rows)).encode()


def test_image_size_and_tsv():
    assert image_size(_png(8000, 4500)) == (8000, 4500)
    jpeg = b"\xff\xd8\xff\xe0\0\4ab\xff\xc0\0\x11\x08" + struct.pack(">HH", 582, 327)
    assert image_size(jpeg) == (327, 582)
    for bad in (b"", b"GIF89a", b"\xff\xd8\xff", b"\xff\xd8\xff\xe0\0\0" * 5000, b"\x89PNG\r\n\x1a\n"):
        assert image_size(bad) is None
    text, n, conf = parse_tsv(_tsv((1, 95, "Llandudno"), (1, 90, "Pier"), (2, 99, "ye"),
                                   (2, 99, "—"), (3, 30, "ghost"),
                                   (4, 80, "우사"), (5, 90, "EXIT")).decode(), 60)
    assert text == "Llandudno Pier\n우사\nEXIT" and n == 4 and 85 < conf < 95
    assert parse_tsv("junk\n5\t1\n", 60) == ("", 0, 0.0)


async def test_ocr_rescales_large_and_falls_back(tmp_path):
    p = tmp_path / "big.png"
    p.write_bytes(_png(8000, 4500))
    ctx = FakeContext(Ocr)
    ctx.bins["ffmpeg"] = BinResult(0, b"\x89PNG small", b"")

    def tess(argv, *_a, **_k):
        if "--list-langs" in argv:
            return BinResult(0, b"List of available languages (2):\neng\nkor\n", b"")
        return BinResult(0, _tsv((1, 91, "@llandudno_pier"), (1, 91, "https://example.org")), b"")
    ctx.bins["tesseract"] = tess
    ent = _file_entity(p, "image")
    r = await run_module(Ocr, ctx, ent)
    calls = ctx.bin_calls
    assert all(c["network"] is False for c in calls)
    scale = calls[1]["argv"]
    assert scale.index("-max_pixels") < scale.index("-i")       # a JPEG can hide a second, larger size
    assert scale[scale.index("-f") + 1] == "png_pipe" and "scale=2500:1406:flags=lanczos" in scale
    ocr = [c for c in calls if "tsv" in c["argv"]]
    assert ocr[0]["workdir_files"] == {"scaled.png": b"\x89PNG small"} and "eng+kor" in ocr[0]["argv"]
    assert [c["argv"][c["argv"].index("--psm") + 1] for c in ocr] == ["3", "11"]     # few words: second pass
    assert r.get("image", "big.png").attrs["ocr_words"] == 2
    assert (ent.id, "username:llandudno_pier") in r.rels("mentions")


async def test_ocr_enlarges_small(tmp_path):
    p = tmp_path / "s.png"
    for size, want in (((327, 582), "scale=1124:2000:"), ((100, 40), "scale=400:160:")):
        p.write_bytes(_png(*size))
        ctx = FakeContext(Ocr)
        ctx.bins["ffmpeg"] = BinResult(1, b"", b"bad file")         # falls back to the original
        ctx.bins["tesseract"] = lambda argv, *_a, **_k: BinResult(0, b"eng\n", b"")
        r = await run_module(Ocr, ctx, _file_entity(p, "image"))
        assert any(a.startswith(want) for a in ctx.bin_calls[1]["argv"])
        assert ctx.bin_calls[2]["argv"][1] == "input.png" and not r.evidence


async def test_ocr_edges(tmp_path):
    svg = tmp_path / "x.svg"
    svg.write_bytes(b"<svg/>")
    ctx = FakeContext(Ocr)
    await run_module(Ocr, ctx, _file_entity(svg, "image"))
    assert not ctx.bin_calls
    p = tmp_path / "x.png"
    p.write_bytes(_png(60000, 60000))
    ctx.bins["tesseract"] = BinResult(0, b"eng\n", b"")
    r = await run_module(Ocr, ctx, _file_entity(p, "image"))
    assert r.logs[-1].code == "picture_too_big" and len(ctx.bin_calls) == 1
    ctx.bins["tesseract"] = BinResult(1, b"", b"bwrap: denied")
    with pytest.raises(ModuleError, match="does not start: bwrap"):
        await run_module(Ocr, ctx, _file_entity(p, "image"))
    ctx.bins["tesseract"] = BinResult(0, b"List of available languages (1):\nosd\n", b"")
    with pytest.raises(ModuleError, match="language pack"):
        await run_module(Ocr, ctx, _file_entity(p, "image"))


AI = "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"


def test_ai_declaration():
    assert ai_declaration({"JUMBF:ActionsSoftwareAgentName": "GPT-4o", "JUMBF:ActionsDigitalSourceType": [AI]}
                          ) == {
        "source_type": "trainedAlgorithmicMedia", "tool": "GPT-4o", "basis": "C2PA",
        "signature_verified": False}
    assert ai_declaration({"XMP-iptcExt:DigitalSourceType": AI})["basis"] == "IPTC"
    assert ai_declaration({"PNG:Parameters": "a cat\nSteps: 20, Sampler: x"})["basis"] == "PNG parameters"
    for no in ({}, {"JUMBF:ActionsSoftwareAgentName": "Photoshop"}, {"PNG:Parameters": "x"},
               {"XMP:DigitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"},
               {1: AI}):
        assert ai_declaration(no) is None


def test_type_mismatch():
    jpeg = {"File:FileTypeExtension": "jpg", "File:FileType": "JPEG"}
    assert type_mismatch(jpeg, ".png") == "named .png but the content is JPEG"
    assert type_mismatch(jpeg, ".jpeg") is None and type_mismatch(jpeg, "") is None
    assert type_mismatch({}, ".png") is None
    assert type_mismatch({"File:FileTypeExtension": "txt"}, ".log") is None
    assert type_mismatch({"File:FileTypeExtension": "mpo"}, ".jpg") is None


async def test_exif_reports_hints(tmp_path):
    p = tmp_path / "family.png"
    p.write_bytes(b"\xff\xd8\xff")
    ctx = FakeContext(Exif)
    ctx.bins["exiftool"] = BinResult(0, json.dumps([{"File:FileType": "JPEG", "File:FileTypeExtension": "jpg",
                                                     "JUMBF:ActionsDigitalSourceType": AI}]).encode(), b"")
    r = await run_module(Exif, ctx, _file_entity(p, "image"))
    a = r.get("image", "family.png").attrs
    assert a["ai_generated"]["tool"] is None and "JPEG" in a["type_mismatch"]
    assert sum(x.level == "warning" for x in r.logs) == 2


async def test_identity_numbers_and_secrets_are_masked(tmp_path):
    text = "이름: 홍길동\n주민등록번호: 900101-1234567\n카드: 4111 1111 1111 1111\n"
    (tmp_path / "d.txt").write_text(text)
    (tmp_path / "d.pdf").write_bytes(b"%PDF-")
    ctx = FakeContext(DocumentText)
    r = await run_module(DocumentText, ctx, _file_entity(tmp_path / "d.txt"))
    attrs = r.get("file", "d.txt").attrs
    assert attrs["fields"] == {"이름": "홍길동", "주민등록번호": "900101-*******",
                               "카드": "**** **** **** 1111"}
    assert "1234567" not in repr([(e.value, e.attrs) for e in r.entities])
    assert list(ctx.evidence.values()) == [text.encode()]           # the original
    (tmp_path / "d.png").write_bytes(_png(2000, 1500))
    ctx = FakeContext(Ocr)
    ctx.bins["tesseract"] = lambda argv, **_k: BinResult(
        0, b"eng\n" if "--list-langs" in argv else _tsv((1, 91, "Kim"), (1, 91, "900101-1234567")), b"")
    r = await run_module(Ocr, ctx, _file_entity(tmp_path / "d.png", "image"))
    assert r.get("image", "d.png").attrs["ocr_text"] == "Kim 900101-*******"
    assert list(ctx.evidence.values()) == [b"Kim 900101-*******"]        # what was withheld is nowhere
    ctx = FakeContext(Exif)
    ctx.bins["exiftool"] = BinResult(0, json.dumps([{"PDF:Title": "신청서 900101-1234567"}]).encode(), b"")
    r = await run_module(Exif, ctx, _file_entity(tmp_path / "d.pdf"))
    assert r.get("file", "d.pdf").attrs["exif"]["Title"] == "신청서 900101-*******"


async def test_ocr_languages(tmp_path):
    p = tmp_path / "x.png"
    p.write_bytes(_png(1500, 1500))
    have = b"List (4):\neng\nkor\nrus\nchi_sim\n"

    async def used(**settings):
        ctx = FakeContext(Ocr, settings=settings)
        ctx.bins["tesseract"] = lambda argv, **_k: BinResult(
            0, have if "--list-langs" in argv else _tsv((1, 91, "word")), b"")
        r = await run_module(Ocr, ctx, _file_entity(p, "image"))
        argv = ctx.bin_calls[1]["argv"]
        return argv[argv.index("-l") + 1], [x.code for x in r.logs]
    assert await used() == ("eng+kor", [])
    assert await used(case={"ocr_langs": ["rus", "chi_sim"]}) == ("rus+chi_sim", [])
    assert await used(case={"ocr_langs": ["jpn", "rus"]}) == ("rus", ["ocr_lang_missing"])
    assert await used(case={"ocr_langs": []}, modules={"media.ocr": {"languages": ["rus"]}}) == ("rus", [])
    assert await used(case={"ocr_langs": ["-x", "../eng", "eng"]}) == ("eng", [])
    with pytest.raises(ModuleError, match="jpn") as e:
        await used(case={"ocr_langs": ["jpn"]})
    assert e.value.code == "not_installed"


def test_ocr_joins_chinese_and_japanese():
    row = "5\t1\t1\t1\t{}\t1\t0\t0\t9\t9\t{}\t{}\n"
    tsv = "head\n" + "".join(row.format(*x) for x in (
        (1, 96, "东京"), (1, 90, "都"), (1, 95, "10:00"), (2, 93, "中"), (2, 90, "国"),
        (2, 86, "银"), (2, 92, "行"),
        (3, 90, "서울"), (3, 90, "시청"), (4, 91, "\u200eشارع\u200e"), (4, 92, "فهد"), (5, 65, "一")))
    text, words, _ = parse_tsv(tsv, 60)
    assert text == "东京都 10:00\n中国银行\n서울 시청\nشارع فهد" and words == 11


async def test_ocr_reads_a_picture_without_a_name(tmp_path):
    p = tmp_path / ("ab" * 32)          # a frame of a video in the evidence store
    p.write_bytes(_png(1500, 1500))
    ctx = FakeContext(Ocr)
    ctx.bins["tesseract"] = lambda argv, **_k: BinResult(0, b"eng" if "--list-langs" in argv else b"", b"")
    await run_module(Ocr, ctx, _file_entity(p, "image"))
    assert list(ctx.bin_calls[1]["workdir_files"]) == ["input.png"]
    p.write_bytes(b"text")
    r = await run_module(Ocr, FakeContext(Ocr), _file_entity(p, "image"))
    assert "(none)" in r.logs[0].message


async def test_ocr_without_text_and_with_a_secret(tmp_path):
    (tmp_path / "a.png").write_bytes(_png(2000, 1500))
    key = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
    words: list[tuple[int, float, str]] = []

    def tesseract(argv, **_k):
        return BinResult(0, b"eng\nkor\n" if "--list-langs" in argv else _tsv(*words), b"")
    ctx = FakeContext(Ocr)
    ctx.bins["tesseract"] = tesseract
    e = _file_entity(tmp_path / "a.png", "image")
    r = await run_module(Ocr, ctx, e)
    assert [x.code for x in r.logs] == ["no_text"] and not r.entities and not r.evidence
    assert NOTES["no_text"] == ("no readable text found", "읽을 수 있는 글자를 찾지 못했어요")
    # the "=" is no word: what is left is "PrivateKey <key>", or the key alone in its line
    for line in (["PrivateKey", "=", key], [key], ["Password", ":", "hunter2x"]):
        words[:] = [(1, 91, "Meeting"), (1, 91, "today"), *((2, 91, w) for w in line)]
        ctx.evidence.clear()
        r = await run_module(Ocr, ctx, e)
        kept = repr([(x.value, x.attrs) for x in r.entities]) + repr(ctx.evidence) + repr(r.logs)
        assert "Meeting today" in kept and line[-1] not in kept and key[:12] not in kept
        assert "text_secret" in [x.code for x in r.logs]
    assert next(x.attrs for x in r.entities if x.attrs.get("ocr_text"))["ocr_langs_used"] == ["eng", "kor"]


async def test_ocr_langs_used_are_of_the_last_run(tmp_path):
    from osint_os.core.store import Store
    (tmp_path / "a.png").write_bytes(_png(2000, 1500))
    store = Store(tmp_path / "case.db")
    e = _file_entity(tmp_path / "a.png", "image")
    store.upsert_entity(e)
    for langs in (["eng", "kor"], ["kor"]):
        ctx = FakeContext(Ocr, settings={"case": {"ocr_langs": langs}})
        ctx.bins["tesseract"] = lambda argv, **_k: BinResult(
            0, b"eng\nkor\n" if "--list-langs" in argv else _tsv((1, 91, "Meeting"), (1, 91, "today")), b"")
        now = store.get_entity(e.id)
        r = await run_module(Ocr, ctx, Entity("image", e.value, attrs=now["attrs"] | e.attrs))
        for x in r.entities:
            store.upsert_entity(x)
        assert store.get_entity(e.id)["attrs"]["ocr_langs_used"] == langs
    store.close()


# ------------------------------------------------------------------ nothing is left out in silence (1.0.0 E2)
async def _read(tmp_path, text: str):
    p = tmp_path / "a.txt"
    p.write_text(text)
    cut = cuts.begin()
    return await run_module(DocumentText, FakeContext(DocumentText), _file_entity(p)), cut


async def test_many_addresses_are_all_kept(tmp_path):
    r, cut = await _read(tmp_path, "".join(f"a{i}@example.org +4420794{i:05d}\n" for i in range(1000)))
    assert len(r.values("email")) == len(r.values("phone")) == 1000 and not cut and not r.logs


async def test_what_a_limit_cuts_is_said_with_its_number(tmp_path, monkeypatch):
    for name, cap in (("MAX_PER_TYPE", 3), ("MAX_FIELDS", 2), ("MAX_DATES", 1), ("MAX_SCAN", 1000)):
        monkeypatch.setattr(ts, name, cap)
    r, cut = await _read(tmp_path, "\n".join(
        [f"a{i}@example.org" for i in range(10)] + [f"Label {'abcdef'[i]}: x" for i in range(6)]
        + [f"0{i}/01/2006" for i in range(1, 4)] + [f"@user_{i}" for i in range(4)] + ["y" * 1000]))
    said = [x.message for x in r.logs if x.code in ("text_more", "text_end")]
    assert said[0].startswith("only the first 1000 characters were looked through; the ")
    assert said[1:] == [f"{x} were found; there were too many to keep them all" for x in (
        "7 more e-mail addresses", "4 more labelled lines", "3 more clues of other kinds")]
    assert cut and "partial" in {x.code for x in r.logs}        # the report then names the gap
    assert note_text("text_more", said[1], True).startswith("이메일 주소 7개를 더 찾았지만")
    assert len(r.values("email")) == 3


@pytest.mark.parametrize("digits", ["١٩٢.0.2.1", "1٩2.0.2.1", "１９２.0.2.1", "٢٠٢٤-٠١-٠٢",
                                    "٣٧.5665, 126.9780", "010-١٢٣٤-5678", "+٨٢ 10 1234 5678", "²³.0.2.1"])
async def test_digits_of_another_script_do_not_stop_a_file(tmp_path, digits):
    r, _ = await _read(tmp_path, f"see {digits} and then b@example.org")
    assert r.values("email") == {"b@example.org"} and not r.values("ip")
