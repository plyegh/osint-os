"""One large picture at a time, and none that is too big: codes, hashes and OCR share the budget."""
from __future__ import annotations

import asyncio
import struct
import zlib

import pytest
from conftest import FakeContext, run_module

from osint_os.core.entities import Entity
from osint_os.core.module import BinResult
from osint_os.core.sandbox import STILL_LIMITS, tool_limits
from osint_os.modules.media import _picture as pic
from osint_os.modules.media.codes import Codes
from osint_os.modules.media.hashes import FileHashes
from osint_os.modules.media.ocr import Ocr


def png(w: int, h: int, depth: int = 8, colour: int = 2) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, depth, colour, 0, 0, 0))


def entity(tmp_path, data: bytes, name: str = "a.png") -> Entity:
    p = tmp_path / name
    p.write_bytes(data)
    return Entity("image", name, attrs={"path": str(p)})


def test_budget_counts_the_bytes_of_a_pixel():
    assert pic.check_size(png(1000, 1000), "png") == 3_000_000
    assert pic.check_size(png(1000, 1000, 16, 6), "png") == 8_000_000
    assert pic.check_size(png(14000, 14000), "png") < pic.MAX_DECODED       # 196 million pixels, 3 bytes each
    with pytest.raises(pic.TooBig, match="14000x14000 pixels, 1495 MB of memory; at most 768 MB"):
        pic.check_size(png(14000, 14000, 16, 6), "png")
    assert pic.check_size(b"\x89PNG\r\n\x1a\n", "png") == pic.MAX_DECODED      # unknown: waits for its turn


@pytest.mark.parametrize("module", [Codes, FileHashes, Ocr])
async def test_too_big_is_said_and_never_decoded(tmp_path, module):
    ctx = FakeContext(module)
    ctx.bins["tesseract"] = BinResult(0, b"eng\n", b"")
    r = await run_module(module, ctx, entity(tmp_path, png(14000, 14000, 16, 6)))
    note = next(x for x in r.logs if x.code == "picture_too_big")
    assert note.level == "warning" and "Save a smaller copy" in note.message
    assert not [c for c in ctx.bin_calls if "-i" in c["argv"] or "stdout" in c["argv"]]


async def test_large_pictures_take_turns_over_all_modules(tmp_path):
    now, most = 0, 0

    async def tool(self, argv, **kw):
        nonlocal now, most
        if "--list-langs" in argv:
            return BinResult(0, b"eng\n", b"")
        now += 1
        most = max(most, now)
        await asyncio.sleep(0.01)
        now -= 1
        return BinResult(1, b"", b"")

    ctxs = [type("C", (FakeContext,), {"run_bin": tool})(m) for m in (Codes, FileHashes, Ocr) * 2]
    for size, want in (((9000, 9000), 1), ((900, 900), 6)):
        now = most = 0
        e = entity(tmp_path, png(*size))
        await asyncio.gather(*(run_module(c.module_cls, c, e) for c in ctxs), return_exceptions=True)
        assert most == want


def test_a_still_picture_has_less_memory_than_a_video():
    still = ["-f", "png_pipe", "-c:v", "png", "-i", "input", "-f", "rawvideo", "pipe:1"]
    assert tool_limits("ffmpeg", still) == STILL_LIMITS and STILL_LIMITS.memory == 2 << 30
    assert tool_limits("ffmpeg", ["-f", "mov", "-i", "a", "-f", "png_pipe", "x"]).memory > STILL_LIMITS.memory


def webp(canvas: tuple[int, int], inner: tuple[int, int], animated: bool = False) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return kind + struct.pack("<I", len(data)) + data + b"\0" * (len(data) & 1)

    def size(w: int, h: int) -> bytes:
        return (w - 1).to_bytes(3, "little") + (h - 1).to_bytes(3, "little")
    picture = chunk(b"VP8L", b"\x2f" + struct.pack("<I", inner[0] - 1 | inner[1] - 1 << 14) + b"\x07" * 13)
    if animated:
        picture = chunk(b"ANIM", bytes(6)) + chunk(b"ANMF", bytes(6) + size(10, 10) + bytes(4) + picture)
    body = b"WEBP" + chunk(b"VP8X", bytes(4) + size(*canvas)) + picture
    return b"RIFF" + struct.pack("<I", len(body)) + body


def test_a_webp_is_as_large_as_the_picture_in_it():
    for animated in (False, True):
        small = webp((100, 100), (16383, 16383), animated)
        assert len(small) < 120 and pic.fixed_size(small) == (16383, 16383)
        with pytest.raises(pic.TooBig, match="16383x16383"):
            pic.check_size(small, "webp")
        assert pic.fixed_size(webp((800, 600), (400, 300), animated)) == (800, 600)
    for n in range(12, 60):                     # cut off anywhere
        pic.fixed_size(webp((100, 100), (50, 50))[:n])


def gif(w: int, h: int, frames: int, frame: tuple[int, int] | None = None) -> bytes:
    one = b"\x2c" + struct.pack("<HHHHB", 0, 0, *(frame or (w, h)), 0) + b"\x02\x01\0\0"
    return b"GIF89a" + struct.pack("<HHBBB", w, h, 0, 0, 0) + one * frames + b"\x3b"


def tiff(w: int, h: int, pages: int) -> bytes:
    out = b"II*\0" + struct.pack("<I", 8)
    for n in range(pages):
        tags = b"".join(struct.pack("<HHII", tag, 4, 1, v) for tag, v in ((256, w), (257, h)))
        out += struct.pack("<H", 2) + tags + struct.pack("<I", 0 if n == pages - 1 else len(out) + 30)
    return out


def test_only_what_is_decoded_counts():
    assert pic.check_size(gif(640, 480, 300), "gif") == 640 * 480 * 9
    assert pic.check_size(tiff(2480, 3508, 30), "tiff") == 2480 * 3508 * 8
    assert pic.fixed_size(gif(640, 480, 300)) == (640, 480 * 300)       # tesseract opens them all
    for large in (gif(12000, 9000, 1), gif(10, 10, 1, (12000, 9000)), gif(12000, 9000, 1, (10, 10))):
        with pytest.raises(pic.TooBig, match="12000x9000"):
            pic.check_size(large, "gif")


@pytest.mark.parametrize(("name", "data"), [("a.gif", gif(640, 480, 300)), ("a.tif", tiff(2480, 3508, 30))])
async def test_ocr_reads_the_first_of_many_pictures(tmp_path, name, data):
    ctx = FakeContext(Ocr)
    ctx.bins["ffmpeg"] = BinResult(0, b"P5 1 1 255\nx", b"")
    ctx.bins["tesseract"] = BinResult(0, b"eng\n", b"")
    await run_module(Ocr, ctx, entity(tmp_path, data, name))
    calls = [c["argv"] for c in ctx.bin_calls]
    assert calls[1][0] == "ffmpeg" and calls[2][:2] == ["tesseract", "first.pgm"]
