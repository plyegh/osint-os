"""media.ocr — text inside a local picture (tesseract, offline, sandboxed).

The picture is copied into the sandbox under a constant name and tesseract runs without
network. Weak words are dropped (``min_confidence``, ``parse_tsv``), because OCR of photographs
invents words; what is left can still be misread, so check it against the picture.
Languages: ``modules."media.ocr".languages`` (default English, Korean, Welsh; missing language
packs are skipped). Pictures much larger or smaller than what tesseract is good at are first
rescaled with ``ffmpeg``, also sandboxed, with the demuxer and decoder fixed to JPEG or PNG (so
none of ffmpeg's other parsers can be reached by a crafted file). OCR reads letters only: it does not
recognise people or faces.
"""

from __future__ import annotations

import asyncio
import re
import struct
from collections.abc import AsyncIterator

from ...core.entities import Entity, Finding
from ...core.module import BinResult, Context, Module, ModuleError
from ._common import clip, info, mk, opt, opt_int
from ._files import input_path, read_all, safe_suffix
from ._textscan import dates, findings

DEFAULT_MAX = 256 * 1024**2
DEFAULT_LANGS = ("eng", "kor", "cym")
_LANG = re.compile(r"^[a-z]{3}(?:_[a-z]{3,4})?$")
IMAGE_SUFFIXES = frozenset({".jpg", ".jpeg", ".png", ".gif", ".webp", ".tif", ".tiff", ".bmp"})
LARGE_EDGE = 2500       # longest edge of a reduced picture
SMALL_EDGE = 2000       # longest edge of an enlarged one, at most MAX_ENLARGE times
MAX_ENLARGE = 4
RESCALE_OUTSIDE = (1000, 3000)
MAX_PIXELS = 200_000_000
SPARSE_BELOW = 5        # fewer words than this in page mode: retry as scattered text (signs, photos)


def image_size(data: bytes) -> tuple[int, int] | None:
    """(width, height) of a JPEG or PNG from its header; None for anything else."""
    if data[:8] == b"\x89PNG\r\n\x1a\n" and data[12:16] == b"IHDR" and len(data) >= 24:
        w, h = struct.unpack(">II", data[16:24])
        return w, h
    if data[:3] != b"\xff\xd8\xff":
        return None
    pos = 2
    for _ in range(1000):
        if pos + 9 > len(data) or data[pos] != 0xFF:
            return None
        marker = data[pos + 1]
        if marker == 0xFF:              # fill byte
            pos += 1
            continue
        if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
            h, w = struct.unpack(">HH", data[pos + 5:pos + 9])
            return w, h
        pos += 2 + max(2, int.from_bytes(data[pos + 2:pos + 4], "big"))
    return None


def _strong(word: str, conf: float) -> bool:
    """A word that is long or certain enough to be real text rather than texture."""
    alnum = [c for c in word if c.isalnum()]
    if len(alnum) >= 4:
        return True
    if any(c >= "\u1100" for c in alnum):       # Hangul, kana, CJK: words are short
        return len(alnum) >= 2 and conf >= 75
    return len(alnum) == 3 and conf >= 85


def parse_tsv(tsv: str, min_conf: int) -> tuple[str, int, float]:
    """(text by line, words, mean confidence) of ``tesseract ... tsv``.

    Keeps words with confidence >= min_conf, and only on lines with at least one strong word:
    foliage, bricks and fabric otherwise come out as confident one- and two-letter "words".
    """
    lines: dict[tuple[str, ...], list[tuple[str, float]]] = {}
    for row in tsv.splitlines()[1:200_000]:
        col = row.split("\t")
        if len(col) != 12 or col[0] != "5":
            continue
        try:
            conf = float(col[10])
        except ValueError:
            continue
        word = clip(col[11], 200).strip()
        if conf >= min_conf and any(c.isalnum() for c in word):
            lines.setdefault(tuple(col[1:5]), []).append((word, conf))
    kept = [ws for ws in lines.values() if any(_strong(w, c) for w, c in ws)]
    confs = [c for ws in kept for _, c in ws]
    text = "\n".join(" ".join(w for w, _ in ws) for ws in kept)
    return text, len(confs), (sum(confs) / len(confs) if confs else 0.0)


class Ocr(Module):
    name = "media.ocr"
    title = "Text in a picture (OCR)"
    description = "Reads printed text in a local picture (signs, screenshots, documents) with tesseract."
    category = "media"
    input_types = frozenset({"image"})
    output_types = frozenset({"email", "url", "phone", "username"})
    level = "passive"
    hosts = ()
    requires_bins = ("tesseract", "ffmpeg")
    timeout = 320.0
    catalog_refs = ()

    async def _languages(self, ctx: Context) -> str:
        want = opt(ctx, self.name, "languages", DEFAULT_LANGS)
        want = [x for x in want if isinstance(x, str) and _LANG.fullmatch(x)] if isinstance(
            want, (list, tuple)) else list(DEFAULT_LANGS)
        res = await ctx.run_bin(["tesseract", "--list-langs"], timeout=20.0, network=False)
        if res.returncode != 0:
            raise ModuleError(f"tesseract does not start: {clip(res.stderr.decode('utf-8', 'replace'), 200)}")
        have = set((res.stdout + b"\n" + res.stderr).decode("utf-8", "replace").split())
        langs = [x for x in want[:8] if x in have]
        if not langs:
            raise ModuleError("no tesseract language pack installed (tesseract-ocr-eng)")
        return "+".join(langs)

    async def _rescale(self, ctx: Context, fname: str, data: bytes) -> tuple[str, bytes]:
        size = image_size(data)
        if size is None or RESCALE_OUTSIDE[0] <= max(size) <= RESCALE_OUTSIDE[1]:
            return fname, data
        if size[0] * size[1] > MAX_PIXELS:
            raise ModuleError(f"picture too large for OCR ({size[0]}x{size[1]})")
        kind = ("png_pipe", "png") if data.startswith(b"\x89PNG") else ("jpeg_pipe", "mjpeg")
        edge = max(size)
        target = LARGE_EDGE if edge > LARGE_EDGE else min(SMALL_EDGE, edge * MAX_ENLARGE)
        w, h = (max(1, round(x * target / edge)) for x in size)
        res = await ctx.run_bin(
            ["ffmpeg", "-nostdin", "-hide_banner", "-loglevel", "error", "-protocol_whitelist", "file,pipe",
             "-f", kind[0], "-c:v", kind[1], "-i", fname, "-frames:v", "1",
             "-vf", f"scale={w}:{h}:flags=lanczos", "-pix_fmt", "gray",
             "-f", "image2pipe", "-c:v", "png", "pipe:1"],
            timeout=40.0, network=False, workdir_files={fname: data})
        if res.timed_out or res.returncode != 0 or not res.stdout.startswith(b"\x89PNG"):
            ctx.log("warning", "could not rescale the picture; using the original")
            return fname, data
        return "scaled.png", res.stdout

    async def _tesseract(self, ctx: Context, fname: str, data: bytes, langs: str, psm: str) -> BinResult:
        res = await ctx.run_bin(["tesseract", fname, "stdout", "-l", langs, "--psm", psm, "tsv"],
                                timeout=130.0, network=False, workdir_files={fname: data})
        if res.timed_out:
            raise ModuleError("tesseract timed out")
        if res.returncode != 0:
            raise ModuleError(f"tesseract failed (exit {res.returncode}): "
                              f"{clip(res.stderr.decode('utf-8', 'replace'), 200)}")
        return res

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        max_bytes = opt_int(ctx, n, "max_bytes", DEFAULT_MAX, 1, 1024**3)
        min_conf = opt_int(ctx, n, "min_confidence", 60, 0, 100)
        path, _ = input_path(entity, max_bytes)
        suffix = safe_suffix(path)
        if suffix not in IMAGE_SUFFIXES:
            yield info(f"picture format {suffix or '(none)'} is not supported by OCR")
            return
        data = await asyncio.to_thread(read_all, path, max_bytes)
        langs = await self._languages(ctx)
        fname, data = await self._rescale(ctx, "input" + suffix, data)
        best = ("", 0, 0.0)
        for psm in ("3", "11"):
            res = await self._tesseract(ctx, fname, data, langs, psm)
            got = parse_tsv(res.stdout.decode("utf-8", "replace"), min_conf)
            if got[1] > best[1]:
                best = got
            if best[1] >= SPARSE_BELOW:
                break
        text, words, conf = best
        if not words:
            yield info("no readable text found in this picture")
            return
        ev = await ctx.save_evidence(text.encode("utf-8"), content_type="text/plain",
                                     note=f"{n}: recognised text ({langs})", entity_ids=[entity.id])
        yield ev
        upd = mk(entity.type, entity.value, n, text_evidence=ev.sha256, ocr_text=clip(text, 2000),
                 ocr_words=words, ocr_confidence=round(conf), ocr_languages=langs, dates=dates(text))
        if upd:
            yield upd
        for f in findings(entity, text, n, ev.sha256):
            yield f
