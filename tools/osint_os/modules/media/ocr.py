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
``MAX_PIXELS_FIXED`` pixels over all pages, or when their size cannot be read. Of a long animation or a TIFF
with many pages only the first picture is read then. OCR reads letters only:
it does not recognise people or faces.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import AsyncIterator, Mapping

from ...core.detect import mask_sensitive
from ...core.entities import Entity, Finding
from ...core.module import BinResult, Context, Module, ModuleError
from ._common import clip, dedupe, info, mk, opt, opt_int, warn
from ._files import input_path, read_all, safe_suffix
from ._notes import SECRETS, part, say
from ._picture import SCALE, TooBig, check_size, fixed_size, grey, image_size, one_at_a_time, picture_kind
from ._secrets import without_secrets
from ._textscan import TYPES, findings, left_out, look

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
SPARSE_BELOW = 5        # fewer words than this in page mode: retry as scattered text (signs, photos)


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
    description = ("Reads printed text in a local picture (signs, screenshots, documents) with tesseract. "
                   "What "
                   "looks like a secret is left out; look at the picture for the rest.")
    description_ko = ("사진 속 인쇄된 글자(간판, 화면 캡처, 문서)를 tesseract로 읽어요. 비밀 정보로 "
                      "보이는 것은 "
                      "빼고 저장하니, 나머지는 사진에서 확인하세요.")
    category = "media"
    input_types = frozenset({"image"})
    output_types = TYPES
    level = "passive"
    hosts = ()
    requires_bins = ("tesseract", "ffmpeg")
    timeout = 400.0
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
            size, first = fixed_size(data), fixed_size(data, only_first=True)
            kind = picture_kind(data)
            many = size is None or size[0] * size[1] > MAX_PIXELS_FIXED
            if many and first and first[0] * first[1] <= MAX_PIXELS_FIXED and kind in ("gif", "tiff"):
                ctx.log("warning", "too many pages or pictures in this file: only the first one is read")
                return "first.pgm", await grey(ctx, data, str(kind), SCALE, "pgm")
            if size is None or 0 in size:
                raise ModuleError("cannot read the picture's size; convert it to PNG first", code="bad_input")
            if size[0] * size[1] > MAX_PIXELS_FIXED:
                raise ModuleError(f"picture too large for OCR ({size[0]}x{size[1]} in all); convert it to "
                                  "PNG first", code="bad_input")
            return fname, data
        if 0 in size:
            raise ModuleError("the picture has no size: it is damaged", code="bad_input")
        if RESCALE_OUTSIDE[0] <= max(size) <= RESCALE_OUTSIDE[1]:
            return fname, data
        need = check_size(data, "png" if data.startswith(b"\x89PNG") else "jpeg")
        kind = ("png_pipe", "png") if data.startswith(b"\x89PNG") else ("jpeg_pipe", "mjpeg")
        edge = max(size)
        target = LARGE_EDGE if edge > LARGE_EDGE else min(SMALL_EDGE, edge * MAX_ENLARGE)
        w, h = (max(1, round(x * target / edge)) for x in size)
        async with one_at_a_time(need):
            res = await ctx.run_bin(
                ["ffmpeg", "-nostdin", "-hide_banner", "-loglevel", "error", "-threads", "1",
                 "-filter_threads", "1", "-protocol_whitelist", "file,pipe", "-max_pixels", str(MAX_PIXELS),
                 "-f", kind[0], "-c:v", kind[1], "-i", fname, "-frames:v", "1",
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
        size = image_size(data) or fixed_size(data) or (0, 0)
        async with one_at_a_time(size[0] * size[1] * 3):        # 0.7 GB for 36 million pixels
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
        try:
            fname, data = await self._rescale(ctx, "input" + suffix, data)
        except TooBig as e:
            yield e.note
            return
        if fname == "first.pgm":
            yield part()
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
            yield say("no_text")
            if entity.attrs.get("ocr_text") and (upd := mk(entity.type, entity.value, n)):  # of an import
                upd.attrs.update(ocr_text="", ocr_words=0)
                yield upd
            return
        # Left out everywhere: numbers of persons and cards, and what looks like a key, password or phrase
        text, kinds = await asyncio.to_thread(without_secrets, mask_sensitive(text), "[…]")
        for kind in kinds:
            yield say("text_secret", warning=True, kind=SECRETS[kind][0])
        clues = await look(text)
        for note in left_out(clues.left, clues.unread):
            yield note
        ev = await ctx.save_evidence(text.encode("utf-8"), content_type="text/plain",
                                     note=f"{n}: recognised text ({langs})", entity_ids=[entity.id])
        yield ev
        if entity.attrs.get("ocr_langs_used") and (upd := mk(entity.type, entity.value, n)):
            upd.attrs["ocr_langs_used"] = None      # lists are put together; these are of the last run only
            yield upd
        upd = mk(entity.type, entity.value, n, text_evidence=ev.sha256, ocr_text=clip(text, 2000),
                 ocr_words=words, ocr_confidence=round(conf), ocr_languages=langs,
                 ocr_langs_used=langs.split("+"), dates=clues.dates)
        if upd:
            yield upd
        for f in findings(entity, clues, n, ev.sha256):
            yield f
