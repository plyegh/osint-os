"""Pictures for media.codes, media.hashes and media.frames: recognise the format by content, let the
sandboxed ffmpeg decode it with a fixed demuxer and decoder, and compare two pictures.

The engine itself never decodes a picture. What comes back is raw grey pixels of a size we asked for.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Mapping

from ...core.entities import Entity, Finding
from ...core.module import Context, ModuleError
from ._common import rel
from ._notes import say

MAX_BYTES = 256 * 1024**2
MAX_PIXELS = 200_000_000
#: format -> (demuxer, decoder) of ffmpeg
KINDS = {"jpeg": ("jpeg_pipe", "mjpeg"), "png": ("png_pipe", "png"), "webp": ("webp_pipe", "webp"),
         "gif": ("gif", "gif"), "bmp": ("bmp_pipe", "bmp"), "tiff": ("tiff_pipe", "tiff")}
_WHITE = ("format=yuva444p,split[a][b];[a]drawbox=color=white:t=fill:replace=1[w];"
          "[w][b]overlay=format=yuv444,format=gray")


def picture_kind(data: bytes) -> str | None:
    """The format by its first bytes, whatever the file is called; ``heic`` also stands for AVIF."""
    if data[:3] == b"\xff\xd8\xff":
        return "jpeg"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if data[:2] == b"BM" and data[6:10] == b"\0\0\0\0":
        return "bmp"
    if data[:4] in (b"II*\0", b"MM\0*"):
        return "tiff"
    if data[4:8] == b"ftyp" and data[8:12] in (b"heic", b"heix", b"heim", b"heis", b"hevc", b"mif1", b"msf1",
                                               b"avif", b"avis"):
        return "heic"
    return None


async def grey(ctx: Context, data: bytes, kind: str, scale: str, fmt: str, timeout: float = 40.0) -> bytes:
    """First picture of ``data`` in 8-bit grey, on white where it is transparent. ``scale`` is our own
    constant; ``fmt`` is ``pgm`` or ``rawvideo``."""
    demuxer, decoder = KINDS[kind]
    see_through = kind in ("png", "webp", "gif")
    out = ["-f", "image2pipe", "-c:v", "pgm"] if fmt == "pgm" else ["-f", "rawvideo"]
    res = await ctx.run_bin(
        ["ffmpeg", "-nostdin", "-hide_banner", "-loglevel", "error", "-threads", "1",
         "-protocol_whitelist", "file,pipe", "-max_pixels", str(MAX_PIXELS), "-f", demuxer, "-c:v", decoder,
         "-i", "input", "-frames:v", "1", "-vf", f"{scale},{_WHITE if see_through else 'format=gray'}",
         "-pix_fmt", "gray", *out, "pipe:1"],
        timeout=timeout, network=False, workdir_files={"input": data})
    if res.timed_out:
        raise ModuleError("decoding the picture took too long", code="timeout")
    if res.returncode != 0 or not res.stdout:
        raise ModuleError("the picture cannot be decoded; it is damaged or too large", code="bad_input")
    return res.stdout


# ---------------------------------------------------------------- pictures that look alike
WIDTH, HEIGHT = 9, 8            # 8 differences in each of 8 rows
#: Scaled down in two steps: one step over a large picture would only look at a few of its rows.
DHASH_SCALE = f"scale=144:128:flags=area,scale={WIDTH}:{HEIGHT}:flags=area"
EDGE = 3                        # grey levels between two cells that count as an edge
MIN_EDGES = 20                  # of 64; fewer: an empty wall, a night sky, a page of text
MAX_DISTANCE = 6
MAX_LINKS = 50
_DHASH = re.compile(r"[0-9a-f]{16}")


def dhash(pixels: bytes) -> str | None:
    """64-bit difference hash of 9x8 grey pixels, or None when the picture is too flat to compare."""
    if len(pixels) != WIDTH * HEIGHT:
        return None
    bits = edges = 0
    for y in range(HEIGHT):
        row = pixels[y * WIDTH:(y + 1) * WIDTH]
        for a, b in zip(row, row[1:], strict=False):
            bits = bits << 1 | (a > b)
            edges += abs(a - b) >= EDGE
    if edges < MIN_EDGES or not 8 <= bits.bit_count() <= 56:    # one smooth slope from side to side
        return None
    return f"{bits:016x}"


def distance(a: str, b: str) -> int:
    return (int(a, 16) ^ int(b, 16)).bit_count()


async def picture_hash(ctx: Context, data: bytes, kind: str) -> str | None:
    return dhash(await grey(ctx, data, kind, DHASH_SCALE, "rawvideo", 30.0))


def known_pictures(ctx: Context) -> dict[str, str]:
    """entity id -> dhash of the pictures of this case, from the engine: ``ctx.settings["picture_hashes"]``,
    a mapping or a function that returns one (asked as late as possible)."""
    got: Mapping[str, str] | Callable[[], Mapping[str, str]] | None = ctx.settings.get("picture_hashes")
    if callable(got):
        got = got()
    return {str(k): v for k, v in got.items() if isinstance(v, str) and _DHASH.fullmatch(v)} if isinstance(
        got, Mapping) else {}


def alike(entity: Entity, value: str, known: Mapping[str, str], module: str,
          skip: str = "") -> Iterator[Finding]:
    """``links_to`` relations to pictures at most ``MAX_DISTANCE`` away, the closest first. ``skip``: start of
    the ids that are not compared (frames of the same video)."""
    near = sorted((distance(value, h), eid) for eid, h in known.items()
                  if eid != entity.id and not (skip and eid.startswith(skip)))
    for n, eid in [x for x in near if x[0] <= MAX_DISTANCE][:MAX_LINKS]:
        link = rel(entity, entity, "links_to", module, role="looks_alike", distance=n)
        # the same pair is one relation, whichever picture is looked at first
        link.src, link.dst = sorted((entity.id, eid))
        yield link
        yield say("looks_alike", other=eid.partition(":")[2], distance=n)
