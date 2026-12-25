"""media.ocr — text inside a local picture (tesseract, offline, sandboxed).

The picture is copied into the sandbox under a constant name and tesseract runs without
network. Weak words are dropped (``min_confidence``, ``parse_tsv``), because OCR of photographs
invents words; what is left can still be misread, so check it against the picture.
Languages: the case setting ``ocr_langs`` (at most ``MAX_LANGS``; those that are not
installed are named in a warning), else ``modules."media.ocr".languages``, else English and Korean. Every
further language costs time and makes more mistakes: Latin letters are easily read into Arabic.
Pictures much larger or smaller than what tesseract is good at are first
rescaled with ``ffmpeg``, also sandboxed, with the demuxer and decoder fixed to JPEG or PNG (so
none of ffmpeg's other parsers can be reached by a crafted file). tesseract never gets a JPEG or PNG
with an edge above 4000 pixels; other formats cannot be reduced here and are refused above
``MAX_PIXELS_FIXED`` pixels over all pages, or when their size cannot be read. OCR reads letters only:
it does not recognise people or faces.
"""

from __future__ import annotations

import asyncio
import re
import struct
from collections.abc import AsyncIterator, Mapping

from ...core.detect import mask_sensitive
from ...core.entities import Entity, Finding
from ...core.module import BinResult, Context, Module, ModuleError
from ._common import clip, dedupe, info, mk, opt, opt_int, warn
from ._files import input_path, read_all, safe_suffix
from ._notes import say
from ._picture import picture_kind
from ._textscan import TYPES, dates, findings

DEFAULT_MAX = 256 * 1024**2
DEFAULT_LANGS = ("eng", "kor")
MAX_LANGS = 3
#: name of the language pack -> (English, Korean) name
_LANG = re.compile(r"^[a-z]{3}(?:_[a-z]{3,4})?$")
_DIRECTION = {0x200E: None, 0x200F: None}       # marks tesseract puts around Arabic, not in the picture
IMAGE_SUFFIXES = frozenset({".jpg", ".jpeg", ".png", ".gif", ".webp", ".tif", ".tiff", ".bmp"})
LARGE_EDGE = 2500       # longest edge of a reduced picture
SMALL_EDGE = 2000       # longest edge of an enlarged one, at most MAX_ENLARGE times
MAX_ENLARGE = 4
RESCALE_OUTSIDE = (1000, 3000)
MAX_EDGE = 4000         # longest edge tesseract gets when the picture can be rescaled
MAX_PIXELS = 200_000_000
MAX_PIXELS_FIXED = 40_000_000   # formats we do not rescale (one A4 page at 600 dpi is 35 million)
MAX_TIFF_PAGES = 20
SPARSE_BELOW = 5        # fewer words than this in page mode: retry as scattered text (signs, photos)


def _total(pages: list[tuple[int, int]]) -> tuple[int, int] | None:
    """Largest width, and the height that gives the pixels of all pages or frames together."""
    if not pages:
        return None
    width = max(w for w, _ in pages)
    return width, -(-sum(w * h for w, h in pages) // width)


def _gif_size(data: bytes) -> tuple[int, int] | None:
    """All frames of a GIF: a frame may be larger than the logical screen in the file header."""
    pos = 13 + (3 << (data[10] & 7) + 1 if data[10] & 0x80 else 0)
    frames: list[tuple[int, int]] = []
    while pos + 10 <= len(data) and data[pos] in (0x21, 0x2C):
        if data[pos] == 0x2C:
            w, h, flags = struct.unpack("<HHB", data[pos + 5:pos + 10])
            if not w or not h:
                return None
            frames.append((w, h))
            pos += 11 + (3 << (flags & 7) + 1 if flags & 0x80 else 0)
        else:
            pos += 2
        while pos < len(data) and data[pos]:        # sub-blocks up to the terminator
            pos += 1 + data[pos]
        pos += 1
    return _total(frames)


def _tiff_size(data: bytes) -> tuple[int, int] | None:
    """All pages of a classic TIFF."""
    order = "<" if data[:2] == b"II" else ">"
    if len(data) < 8 or struct.unpack(order + "H", data[2:4])[0] != 42:
        return None                         # BigTIFF is not read
    pos = struct.unpack(order + "I", data[4:8])[0]
    pages: list[tuple[int, int]] = []
    while pos:
        if len(pages) >= MAX_TIFF_PAGES or not 8 <= pos <= len(data) - 2:
            return None
        count = struct.unpack(order + "H", data[pos:pos + 2])[0]
        end = pos + 2 + 12 * count
        if end + 4 > len(data):
            return None
        dims = {}
        for i in range(pos + 2, end, 12):
            tag, kind = struct.unpack(order + "HH", data[i:i + 4])
            if tag in (256, 257) and kind in (3, 4):        # SHORT or LONG
                raw = data[i + 8:i + 10] if kind == 3 else data[i + 8:i + 12]
                dims[tag] = max(dims.get(tag, 0), int.from_bytes(raw, "little" if order == "<" else "big"))
        if not dims.get(256) or not dims.get(257):
            return None
        pages.append((dims[256], dims[257]))
        pos = struct.unpack(order + "I", data[end:end + 4])[0]
    return _total(pages)


def fixed_size(data: bytes) -> tuple[int, int] | None:
    """(width, height) of a GIF, BMP, WebP or TIFF from its header; None when it cannot be read."""
    if data[:6] in (b"GIF87a", b"GIF89a") and len(data) >= 13:
        return _gif_size(data)
    if data[:2] == b"BM" and len(data) >= 26 and data[14:18] != b"\x0c\0\0\0":
        w, h = struct.unpack("<ii", data[18:26])
        return abs(w), abs(h)
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP" and len(data) >= 30:
        kind = data[12:16]
        if kind == b"VP8X":
            return 1 + int.from_bytes(data[24:27], "little"), 1 + int.from_bytes(data[27:30], "little")
        if kind == b"VP8 " and data[23:26] == b"\x9d\x01\x2a":
            w, h = struct.unpack("<HH", data[26:30])
            return w & 0x3FFF, h & 0x3FFF
        if kind == b"VP8L" and data[20] == 0x2F:
            bits = int.from_bytes(data[21:25], "little")
            return 1 + (bits & 0x3FFF), 1 + (bits >> 14 & 0x3FFF)
        return None
    return _tiff_size(data) if data[:2] in (b"II", b"MM") else None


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


def _spaceless(c: str) -> bool:
    """Han characters and kana: written without spaces, but tesseract puts one after nearly each."""
    return "\u3040" <= c <= "\u30ff" or "\u3400" <= c <= "\u9fff" or "\uf900" <= c <= "\ufaff" or c in "々〆"


def _joined(words: list[tuple[str, float]]) -> list[tuple[str, float]]:
    """Neighbouring words of Chinese or Japanese as one, with their mean confidence."""
    runs: list[list[tuple[str, float]]] = []
    for word in words:
        if runs and _spaceless(runs[-1][-1][0][-1]) and _spaceless(word[0][0]):
            runs[-1].append(word)
        else:
            runs.append([word])
    return [("".join(w for w, _ in r), sum(c for _, c in r) / len(r)) for r in runs]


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
        word = clip(col[11], 200).translate(_DIRECTION).strip()
        if conf >= min_conf and any(c.isalnum() for c in word):
            lines.setdefault(tuple(col[1:5]), []).append((word, conf))
    both = [(ws, _joined(ws)) for ws in lines.values()]
    kept = [(ws, joined) for ws, joined in both if any(_strong(w, c) for w, c in joined)]
    confs = [c for ws, _ in kept for _, c in ws]
    text = "\n".join(" ".join(w for w, _ in joined) for _, joined in kept)
    return text, len(confs), (sum(confs) / len(confs) if confs else 0.0)


class Ocr(Module):
    name = "media.ocr"
    title = "Text in a picture (OCR)"
    title_ko = "사진 속 글자 (OCR)"
    description = "Reads printed text in a local picture (signs, screenshots, documents) with tesseract."
    description_ko = "사진 속 인쇄된 글자(간판, 화면 캡처, 문서)를 tesseract로 읽습니다."
    category = "media"
    input_types = frozenset({"image"})
    output_types = TYPES
    level = "passive"
    hosts = ()
    requires_bins = ("tesseract", "ffmpeg")
    timeout = 320.0
    catalog_refs = ()

    async def _languages(self, ctx: Context) -> tuple[str, list[str]]:
        """(languages for ``-l``, chosen ones that are not installed)."""
        case = ctx.settings.get("case")
        chosen = case.get("ocr_langs") if isinstance(case, Mapping) else None
        want = chosen or opt(ctx, self.name, "languages", DEFAULT_LANGS)
        want = dedupe(x for x in want if isinstance(x, str) and _LANG.fullmatch(x))[:MAX_LANGS] if isinstance(
            want, (list, tuple)) else list(DEFAULT_LANGS)
        res = await ctx.run_bin(["tesseract", "--list-langs"], timeout=20.0, network=False)
        if res.returncode != 0:
            raise ModuleError(f"tesseract does not start: {clip(res.stderr.decode('utf-8', 'replace'), 200)}")
        have = set((res.stdout + b"\n" + res.stderr).decode("utf-8", "replace").split())
        langs = [x for x in want if x in have]
        missing = [x for x in want if x not in have]
        if not langs:
            raise ModuleError("no language pack for text recognition installed "
                              f"({', '.join(missing) or 'eng'})", code="not_installed")
        return "+".join(langs), missing

    async def _rescale(self, ctx: Context, fname: str, data: bytes) -> tuple[str, bytes]:
        size = image_size(data)
        if size is None:
            size = fixed_size(data)
            if size is None:
                raise ModuleError("cannot read the picture's size; convert it to PNG first", code="bad_input")
            if size[0] * size[1] > MAX_PIXELS_FIXED:
                raise ModuleError(f"picture too large for OCR ({size[0]}x{size[1]} in all); convert it to "
                                  "PNG first", code="bad_input")
            return fname, data
        if RESCALE_OUTSIDE[0] <= max(size) <= RESCALE_OUTSIDE[1]:
            return fname, data
        if size[0] * size[1] > MAX_PIXELS:
            raise ModuleError(f"picture too large for OCR ({size[0]}x{size[1]})", code="bad_input")
        kind = ("png_pipe", "png") if data.startswith(b"\x89PNG") else ("jpeg_pipe", "mjpeg")
        edge = max(size)
        target = LARGE_EDGE if edge > LARGE_EDGE else min(SMALL_EDGE, edge * MAX_ENLARGE)
        w, h = (max(1, round(x * target / edge)) for x in size)
        res = await ctx.run_bin(
            ["ffmpeg", "-nostdin", "-hide_banner", "-loglevel", "error", "-protocol_whitelist", "file,pipe",
             "-max_pixels", str(MAX_PIXELS), "-f", kind[0], "-c:v", kind[1], "-i", fname, "-frames:v", "1",
             "-vf", f"scale={w}:{h}:flags=lanczos", "-pix_fmt", "gray",
             "-f", "image2pipe", "-c:v", "png", "pipe:1"],
            timeout=40.0, network=False, workdir_files={fname: data})
        if res.timed_out or res.returncode != 0 or not res.stdout.startswith(b"\x89PNG"):
            if edge > MAX_EDGE:
                raise ModuleError("could not reduce the picture; it is damaged or too large for OCR",
                                  code="timeout" if res.timed_out else "error")
            ctx.log("warning", "could not rescale the picture; using the original")
            return fname, data
        return "scaled.png", res.stdout

    async def _tesseract(self, ctx: Context, fname: str, data: bytes, langs: str, psm: str,
                         timeout: float) -> BinResult:
        res = await ctx.run_bin(["tesseract", fname, "stdout", "-l", langs, "--psm", psm, "tsv"],
                                timeout=timeout, network=False, workdir_files={fname: data})
        if res.timed_out:
            raise ModuleError("tesseract timed out", code="timeout")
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
        if not suffix:              # a frame of a video in the evidence store has no file name
            with open(path, "rb") as fh:
                kind = picture_kind(fh.read(16))
            suffix = f".{kind}" if kind else ""
        if suffix not in IMAGE_SUFFIXES:
            yield info(f"picture format {suffix or '(none)'} is not supported by OCR")
            return
        data = await asyncio.to_thread(read_all, path, max_bytes)
        langs, missing = await self._languages(ctx)
        if missing:
            yield say("ocr_lang_missing", warning=True, langs=", ".join(missing))
        fname, data = await self._rescale(ctx, "input" + suffix, data)
        best = ("", 0, 0.0)
        for psm, limit in (("3", 130.0), ("11", 60.0)):
            try:
                res = await self._tesseract(ctx, fname, data, langs, psm, limit)
            except ModuleError as e:
                if psm == "3" or e.code != "timeout":
                    raise
                yield warn("the second pass, for scattered words, took too long; small texts may be missing",
                           "partial")
                break
            got = parse_tsv(res.stdout.decode("utf-8", "replace"), min_conf)
            if got[1] > best[1]:
                best = got
            if best[1] >= SPARSE_BELOW:
                break
        text, words, conf = best
        if not words:
            yield info("no readable text found in this picture", "no_result")
            return
        ev = await ctx.save_evidence(text.encode("utf-8"), content_type="text/plain",
                                     note=f"{n}: recognised text ({langs})", entity_ids=[entity.id])
        yield ev
        text = mask_sensitive(text)         # identity and card numbers stay in the evidence file only
        upd = mk(entity.type, entity.value, n, text_evidence=ev.sha256, ocr_text=clip(text, 2000),
                 ocr_words=words, ocr_confidence=round(conf), ocr_languages=langs, dates=dates(text))
        if upd:
            yield upd
        for f in findings(entity, text, n, ev.sha256):
            yield f
