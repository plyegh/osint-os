"""Picture previews: only pictures of this case, decoded in the sandbox, re-encoded, small."""
from __future__ import annotations

import asyncio
import os
import shutil
import struct
import zlib
from pathlib import Path

import pytest

from osint_os.core.module import BinResult
from osint_os.studio import thumbs


def png(w: int, h: int) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress((b"\0" + b"\x40\x80\xc0" * w) * h)) + chunk(b"IEND", b""))


def get(root: Path, path: object) -> bytes:
    return asyncio.run(thumbs.Thumbnails().get(root, str(path)))


@pytest.fixture
def root(tmp_path: Path) -> Path:
    d = tmp_path / "files"
    d.mkdir()
    (d / "a.png").write_bytes(png(800, 400))
    return d


def test_only_pictures_of_this_case(root: Path, tmp_path: Path) -> None:
    out = tmp_path / "secret.png"
    out.write_bytes(png(4, 4))
    (root / "link.png").symlink_to(out)
    (root / "text.png").write_bytes(b"<svg onload=alert(1)>")
    (root / "sub").mkdir()
    (root / "bomb.png").write_bytes(png(1, 1)[:16] + struct.pack(">II", 30000, 30000) + png(1, 1)[24:])
    os.mkfifo(root / "fifo.png")
    for bad in (out, root / "link.png", root / "text.png", root / "sub", root / ".." / "secret.png",
                root / "bomb.png", root / "fifo.png", root / "missing.png", "a.png"):
        with pytest.raises(thumbs.NoThumbnail):
            thumbs.read_picture(root, str(bad))
    linked = tmp_path / "linked"
    linked.symlink_to(root)
    with pytest.raises(thumbs.NoThumbnail):
        thumbs.read_picture(linked, str(linked / "a.png"))


@pytest.mark.parametrize("res", [BinResult(1, png(10, 10), b"", False), BinResult(0, b"<html>", b"", False),
                                 BinResult(0, png(900, 10), b"", False), BinResult(0, png(9, 9), b"", True)])
def test_bad_decoder_output_is_not_served(root: Path, monkeypatch, res) -> None:
    async def fake(argv, **kw):
        assert kw["network"] is False and kw["allowed_bins"] == ("ffmpeg",)
        return res
    monkeypatch.setattr(thumbs, "run_sandboxed", fake)
    with pytest.raises(thumbs.NoThumbnail):
        get(root, root / "a.png")


def test_cache(root: Path, monkeypatch) -> None:
    calls = []

    async def fake(argv, **kw):
        calls.append(argv)
        # a JPEG can declare a second, larger size that only the decoder sees
        assert argv.index("-max_pixels") < argv.index("-i") and str(thumbs.MAX_PIXELS) in argv
        return BinResult(0, png(320, 160), b"", False)
    monkeypatch.setattr(thumbs, "run_sandboxed", fake)

    async def go() -> None:
        t = thumbs.Thumbnails()
        await t.get(root, str(root / "a.png"))
        await t.get(root, str(root / "a.png"))
        assert len(calls) == 1
        (root / "a.png").write_bytes(png(80, 40))
        await t.get(root, str(root / "a.png"))
        assert len(calls) == 2
    asyncio.run(go())


@pytest.mark.skipif(not (shutil.which("ffmpeg") and (shutil.which("bwrap") or os.environ.get(
    "OSINT_DEV_NO_SANDBOX"))), reason="ffmpeg or bubblewrap not installed")
def test_real_ffmpeg(root: Path) -> None:
    out = get(root, root / "a.png")
    assert thumbs.image_size(out) == (320, 160)
