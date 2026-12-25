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
