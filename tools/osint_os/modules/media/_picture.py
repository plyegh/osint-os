"""Pictures for media.codes, media.hashes and media.frames: recognise the format by content, let the
sandboxed ffmpeg decode it with a fixed demuxer and decoder, and compare two pictures.

The engine itself never decodes a picture. What comes back is raw grey pixels of a size we asked for.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import struct
from collections.abc import AsyncIterator, Callable, Iterator, Mapping
from itertools import islice
from weakref import WeakKeyDictionary

from ...core.entities import Entity, Finding
from ...core.module import Context, ModuleError
from ._common import rel
from ._notes import say, text

MAX_BYTES = 256 * 1024**2
MAX_PIXELS = 200_000_000
MAX_TIFF_PAGES = 20
MAX_BLOCKS = 10_000             # blocks of a GIF, chunks of a WebP: with more of them the size is not known
MAX_DECODED = 768 << 20         # width x height x bytes per pixel of a picture; the decoder needs a bit more
SMALL = 48 << 20                # decoded pictures up to this size do not wait for each other
#: format -> (demuxer, decoder) of ffmpeg
KINDS = {"jpeg": ("jpeg_pipe", "mjpeg"), "png": ("png_pipe", "png"), "webp": ("webp_pipe", "webp"),
         "gif": ("gif", "gif"), "bmp": ("bmp_pipe", "bmp"), "tiff": ("tiff_pipe", "tiff")}
#: A phone photo keeps its size; larger ones are reduced. zxing itself also looks at reduced copies.
SCALE = "scale=w='min(iw,4096)':h='min(ih,4096)':force_original_aspect_ratio=decrease:flags=area"
_WHITE = ("format=yuva444p,split[a][b];[a]drawbox=color=white:t=fill:replace=1[w];"
          "[w][b]overlay=format=yuv444,format=gray")


_NOT_VIDEO = (b"M4A ", b"M4B ", b"heic", b"heix", b"heim", b"heis", b"mif1", b"msf1", b"avif", b"avis")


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


def container(head: bytes) -> str | None:
    """Demuxer of ffmpeg for the first bytes of a video, or None. No playlists: they name other files."""
    if head[4:8] == b"ftyp":
        return None if head[8:12] in _NOT_VIDEO else "mov"
    if head[4:8] in (b"moov", b"mdat", b"wide", b"free", b"skip"):
        return "mov"
    if head[:4] == b"\x1aE\xdf\xa3":
        return "matroska"
    if head[:4] == b"RIFF" and head[8:12] == b"AVI ":
        return "avi"
    if head[:4] == b"\0\0\x01\xba":
        return "mpeg"
    if head[:16] == bytes.fromhex("3026b2758e66cf11a6d900aa0062ce6c"):
        return "asf"
    if len(head) >= 389 and 0x47 in (head[0], head[4]) and (        # packets of 188 bytes, or 192 (cameras)
            head[0] == head[188] == head[376] or head[4] == head[196] == head[388]):
        return "mpegts"
    return None


def _total(pages: list[tuple[int, int]]) -> tuple[int, int] | None:
    """Largest width, and the height that gives the pixels of all pages or frames together."""
    if not pages:
        return None
    width = max(w for w, _ in pages)
    return width, -(-sum(w * h for w, h in pages) // width)


class _TooMany(ValueError):
    pass


def _gif_sizes(data: bytes) -> Iterator[tuple[int, int]]:
    """The size of each frame of a GIF; a frame may be larger than the logical screen in the file header.
    ``_TooMany``: more than ``MAX_BLOCKS`` blocks, or far more pieces of data than the file needs."""
    blocks, pieces = 0, MAX_BLOCKS + len(data) // 128       # a piece holds 255 bytes, and encoders fill it
    pos = 13 + (3 << (data[10] & 7) + 1 if data[10] & 0x80 else 0)
    while pos + 10 <= len(data) and data[pos] in (0x21, 0x2C):
        blocks += 1
        if blocks > MAX_BLOCKS:
            raise _TooMany
        if data[pos] == 0x2C:
            w, h, flags = struct.unpack("<HHB", data[pos + 5:pos + 10])
            yield w, h
            pos += 11 + (3 << (flags & 7) + 1 if flags & 0x80 else 0)
        else:
            pos += 2
        while pos < len(data) and data[pos]:        # sub-blocks up to the terminator
            pos += 1 + data[pos]
            pieces -= 1
            if pieces < 0:
                raise _TooMany
        pos += 1


def _webp_size(data: bytes) -> tuple[int, int] | None:
    """The largest width and height that a WebP names: of the canvas, or of any picture in it. The decoder
    goes by the picture, whatever the canvas says. None as well with more than ``MAX_BLOCKS`` chunks."""
    sizes: list[tuple[int, int]] = []
    pos = 12
    for _ in range(MAX_BLOCKS):
        if pos + 13 > len(data):
            break
        kind, size = data[pos:pos + 4], int.from_bytes(data[pos + 4:pos + 8], "little")
        body = data[pos + 8:pos + 24]
        pos += 8 + size + (size & 1)
        if kind == b"VP8X" and len(body) >= 10:
            sizes.append((1 + int.from_bytes(body[4:7], "little"), 1 + int.from_bytes(body[7:10], "little")))
        elif kind == b"ANMF" and len(body) >= 12:
            sizes.append((1 + int.from_bytes(body[6:9], "little"), 1 + int.from_bytes(body[9:12], "little")))
            pos -= size + (size & 1) - 16           # the picture is inside
        elif kind == b"VP8 " and body[3:6] == b"\x9d\x01\x2a" and len(body) >= 10:
            w, h = struct.unpack("<HH", body[6:10])
            sizes.append((w & 0x3FFF, h & 0x3FFF))
        elif kind == b"VP8L" and body[:1] == b"\x2f" and len(body) >= 5:
            bits = int.from_bytes(body[1:5], "little")
            sizes.append((1 + (bits & 0x3FFF), 1 + (bits >> 14 & 0x3FFF)))
    else:
        return None
    return (max(w for w, _ in sizes), max(h for _, h in sizes)) if sizes else None


def _tiff_size(data: bytes, only_first: bool = False) -> tuple[int, int] | None:
    """All pages of a classic TIFF, or the first."""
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
        if only_first:
            break
        pos = struct.unpack(order + "I", data[end:end + 4])[0]
    return _total(pages)


def fixed_size(data: bytes, only_first: bool = False) -> tuple[int, int] | None:
    """(width, height) of a GIF, BMP, WebP or TIFF from its header; None when it cannot be read. All pages and
    frames together, for a program that reads them all; ``only_first``: of what our ffmpeg decodes."""
    if data[:6] in (b"GIF87a", b"GIF89a") and len(data) >= 13:
        try:
            frames = list(islice(_gif_sizes(data), 1 if only_first else None))
        except _TooMany:
            return None
        if only_first:
            (w, h), screen = (frames or [(0, 0)])[0], struct.unpack("<HH", data[6:10])
            return (max(w, screen[0]), max(h, screen[1])) if w and h else None
        return _total(frames) if all(w and h for w, h in frames) else None
    if data[:2] == b"BM" and len(data) >= 26 and data[14:18] != b"\x0c\0\0\0":
        w, h = struct.unpack("<ii", data[18:26])
        return abs(w), abs(h)
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP" and len(data) >= 30:
        return _webp_size(data)
    return _tiff_size(data, only_first) if data[:2] in (b"II", b"MM") else None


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


class TooBig(ModuleError):
    """The picture would need more memory than one picture may have. ``note``: what to tell the person."""

    def __init__(self, width: int, height: int, need: int) -> None:
        values = {"size": f"{width}x{height}", "need": need >> 20, "most": MAX_DECODED >> 20}
        super().__init__(text("picture_too_big", **values), code="bad_input")
        self.note = say("picture_too_big", warning=True, **values)


def _pixel_bytes(data: bytes, kind: str) -> int:
    """What one pixel takes in the memory of the decoder, at most."""
    if kind == "png":
        return {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(data[25], 4) * (2 if data[24] == 16 else 1) if len(
            data) > 25 else 8
    if kind == "jpeg":
        return 9 if _progressive(data) else 3       # progressive: all coefficients are kept until the end
    return {"webp": 4, "bmp": 4, "gif": 9, "tiff": 8}.get(kind, 8)


def _progressive(data: bytes) -> bool:
    pos = 2
    for _ in range(1000):
        if pos + 4 > len(data) or data[pos] != 0xFF:
            return True                 # cannot be read: the larger number
        marker = data[pos + 1]
        if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
            return marker not in (0xC0, 0xC1)
        pos += 1 if marker == 0xFF else 2 + max(2, int.from_bytes(data[pos + 2:pos + 4], "big"))
    return True


def first_size(data: bytes) -> tuple[int, int] | None:
    """(width, height) of what our ffmpeg decodes, from the head of the file."""
    return image_size(data) or fixed_size(data, only_first=True)


def check_size(data: bytes, kind: str, size: tuple[int, int] | None = None) -> int:
    """Bytes of the decoded (first) picture going by its head (``size``: ``first_size``, when it is known),
    or ``TooBig``. A head that cannot be read counts as ``MAX_DECODED``; the memory limit of the sandbox holds
    in any case."""
    size = size or first_size(data)
    if size is None:
        return MAX_DECODED
    need = size[0] * size[1] * _pixel_bytes(data, kind)
    if need > MAX_DECODED:
        raise TooBig(*size, need)
    return need


_turns: WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = WeakKeyDictionary()


@contextlib.asynccontextmanager
async def one_at_a_time(size: int) -> AsyncIterator[None]:
    """Decoders that need ``size`` bytes take turns, over all modules and runs of this process, unless it is
    little: several modules look at the same picture at once, and each would decode it."""
    if size < SMALL:
        yield
        return
    async with _turns.setdefault(asyncio.get_running_loop(), asyncio.Lock()):
        yield


async def grey(ctx: Context, data: bytes, kind: str, scale: str, fmt: str, timeout: float = 40.0) -> bytes:
    """First picture of ``data`` in 8-bit grey, on white where it is transparent. ``scale`` is our own
    constant; ``fmt`` is ``pgm`` or ``rawvideo``."""
    demuxer, decoder = KINDS[kind]
    see_through = kind in ("png", "webp", "gif")
    out = ["-f", "image2pipe", "-c:v", "pgm"] if fmt == "pgm" else ["-f", "rawvideo"]
    async with one_at_a_time(check_size(data, kind)):
        res = await ctx.run_bin(
            ["ffmpeg", "-nostdin", "-hide_banner", "-loglevel", "error", "-threads", "1",
             "-filter_threads", "1", "-protocol_whitelist", "file,pipe", "-max_pixels", str(MAX_PIXELS),
             "-f", demuxer, "-c:v", decoder, "-i", "input", "-frames:v", "1",
             "-vf", f"{scale},{_WHITE if see_through else 'format=gray'}", "-pix_fmt", "gray", *out,
             "pipe:1"],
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
