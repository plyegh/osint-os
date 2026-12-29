"""One picture for the eyes of a model (``open_page`` with ``picture``, and ``look``).

The picture is hostile. This process reads its head only; ``ffmpeg`` decodes it in the bubblewrap sandbox
without a network, with a fixed demuxer and decoder, the rules of ``modules/media/_picture.py`` for size and
memory, and one thread. What comes back is a new JPEG. Everything in it that is not picture (EXIF with the
place, comments, colour profiles) is cut out here by its segments, whatever the version of ffmpeg copies.

What cannot be done: hide a number that is painted in the picture. An identity card in a photo is readable.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..core.sandbox import run_sandboxed
from .client import MAX_PICTURE as MAX_BYTES

MAX_INPUT = 64 << 20
SECONDS = 60.0                  # all tries together, waiting for other pictures included
LOOK = (1200, 1200)             # what ``look`` shows at most
PAGE = (1000, 4000)             # the same for the picture of a page
QUALITIES = (3, 6, 11, 20, 31)  # of ffmpeg's JPEG encoder: 2 is the best, 31 the smallest
_ON_WHITE = ("format=rgba,split[a][b];[a]drawbox=color=white:t=fill:replace=1[w];[w][b]overlay=format=rgb,"
             "format=yuvj420p")
#: orientation in EXIF -> filters that turn the picture as a person sees it
_TURN = {2: "hflip", 3: "hflip,vflip", 4: "vflip", 5: "transpose=0", 6: "transpose=1", 7: "transpose=3",
         8: "transpose=2"}


class NoPicture(ValueError):
    """Not in this case, no picture, or one that cannot be decoded."""


@dataclass(frozen=True, slots=True)
class Picture:
    data: bytes
    width: int
    height: int
    full: tuple[int, int]       # size of the original as a person sees it

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {"mime": "image/jpeg", "width": self.width, "height": self.height, "sha256": self.sha256,
                "data": base64.b64encode(self.data).decode("ascii")}


def read_file(path: Path, root: Path) -> bytes:
    """A regular file directly in ``root``; no link is followed."""
    if root.is_symlink() or path.parent != root or path.name in ("", ".", ".."):
        raise NoPicture("the file of this item is not in the folder of the case: ask the investigator to "
                        "add it in OSINT Studio")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        raise NoPicture("the file cannot be read") from None
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= MAX_INPUT:
            raise NoPicture("the file is empty or too large")
        return fh.read(MAX_INPUT)


def find(case: Any, wanted: str) -> bytes:
    """What ``wanted`` stands for in this case: the sha256 of evidence, or the id of an item."""
    if ":" not in wanted:
        if case.store.get_evidence(wanted.lower()) is None:
            raise NoPicture("no evidence with this sha256 in the case")
        return read_evidence(case, wanted.lower())
    ent = case.store.get_entity(wanted)
    if ent is None:
        raise NoPicture(f"no entity {wanted!r} in case")
    if ent["type"] not in ("image", "file"):
        raise NoPicture("only an image or file item, or evidence that is a picture, can be shown")
    if frame := case.frame_path(ent):
        return read_evidence(case, frame.name)
    path = ent["attrs"].get("path")
    if not isinstance(path, str) or not path.startswith("/"):
        raise NoPicture("the case has no file for this item")
    return read_file(Path(path), case.path / "files")


def read_evidence(case: Any, sha256: str) -> bytes:
    path = case.files.path_for(sha256)
    if (case.path / "evidence").is_symlink() or not case.files.unchanged(sha256):
        raise NoPicture("the file of this evidence is missing or was changed")
    data = read_file(path, path.parent)
    if hashlib.sha256(data).hexdigest() != sha256:
        raise NoPicture("the file of this evidence was changed")
    return data


def orientation(data: bytes) -> int:
    """How a JPEG says it must be turned (EXIF tag 274), 1 when it says nothing. Nothing else is read."""
    pos = 2
    for _ in range(50):
        if pos + 4 > len(data) or data[pos] != 0xFF or data[pos + 1] in (0xDA, 0xD9):
            return 1
        size = int.from_bytes(data[pos + 2:pos + 4], "big")
        if data[pos + 1] == 0xE1 and data[pos + 4:pos + 10] == b"Exif\0\0":
            tiff = data[pos + 10:pos + 2 + size]
            order: Any = "little" if tiff[:2] == b"II" else "big"
            at = int.from_bytes(tiff[4:8], order)
            for i in range(at + 2, at + 2 + 12 * min(100, int.from_bytes(tiff[at:at + 2], order)), 12):
                if int.from_bytes(tiff[i:i + 2], order) == 274:
                    value = int.from_bytes(tiff[i + 8:i + 10], order)
                    return value if value in _TURN else 1
            return 1
        pos += 2 + max(2, size)
    return 1


def only_picture(jpeg: bytes) -> bytes:
    """The same JPEG without any segment that a decoder does not need (EXIF, XMP, profiles, comments)."""
    if jpeg[:2] != b"\xff\xd8":
        raise NoPicture("the picture cannot be decoded")
    out, pos = [b"\xff\xd8"], 2
    while pos + 4 <= len(jpeg) and jpeg[pos] == 0xFF:
        marker, end = jpeg[pos + 1], pos + 2 + int.from_bytes(jpeg[pos + 2:pos + 4], "big")
        if marker == 0xDA:
            stop = jpeg.find(b"\xff\xd9", end)          # one scan; nothing after its end is kept
            if stop < 0:
                break
            return b"".join([*out, jpeg[pos:stop + 2]])
        if end < pos + 4 or marker in (0xD8, 0xD9):
            break
        if not 0xE0 <= marker <= 0xEF and marker != 0xFE:
            out.append(jpeg[pos:end])
        pos = end
    raise NoPicture("the picture cannot be decoded")


def _filters(turn: int, part: Mapping[str, int] | None, most: tuple[int, int], see_through: bool) -> str:
    steps = [_TURN[turn]] if turn in _TURN else []
    if part:
        x, y = part["x"], part["y"]
        w, h = min(part["w"], 100 - x), min(part["h"], 100 - y)
        steps.append(f"crop=w='max(1,trunc(iw*{w}/100))':h='max(1,trunc(ih*{h}/100))':x='trunc(iw*{x}/100)'"
                     f":y='trunc(ih*{y}/100)':exact=1")
    steps.append(f"scale=w='min(iw,{most[0]})':h='min(ih,{most[1]})':force_original_aspect_ratio=decrease"
                 ":flags=lanczos+accurate_rnd")
    return ",".join([*steps, _ON_WHITE if see_through else "format=yuvj420p"])


@dataclass(frozen=True, slots=True)
class _Head:
    coder: tuple[str, str]      # demuxer and decoder of ffmpeg
    size: tuple[int, int]
    need: int                   # bytes in memory when decoded
    turn: int
    see_through: bool


def _head(data: bytes) -> _Head:
    """What the first bytes say, once. In a thread: a hostile file can make even this slow."""
    from ..modules.media import _picture as P  # loads every module: at first use only
    kind = P.picture_kind(data)
    if kind == "heic":
        raise NoPicture("HEIC and AVIF pictures cannot be shown: ask the investigator to save it as "
                        "JPEG or PNG")
    if kind not in P.KINDS:
        raise NoPicture("this is not a picture (JPEG, PNG, WebP, GIF, BMP or TIFF)")
    size = P.first_size(data)
    if size is None or min(size) < 1 or size[0] * size[1] > P.MAX_PIXELS:
        raise NoPicture("the size of the picture is not usable")
    need = P.check_size(data, kind, size)           # raises when it would become too large in memory
    return _Head(P.KINDS[kind], size, need, orientation(data) if kind == "jpeg" else 1,
                 kind in ("png", "webp", "gif"))


async def prepare(data: bytes, *, most: tuple[int, int] = LOOK,
                  part: Mapping[str, int] | None = None) -> Picture:
    """``data`` as a small JPEG without metadata. ``part``: x, y, w, h in percent of what a person sees."""
    async with asyncio.timeout(SECONDS):
        head = await asyncio.to_thread(_head, data)
        from ..modules.media import _picture as P  # loaded by now

        demuxer, decoder = head.coder
        before = ["ffmpeg", "-nostdin", "-hide_banner", "-loglevel", "error", "-threads", "1",
                  "-filter_threads", "1", "-protocol_whitelist", "file,pipe", "-max_pixels",
                  str(P.MAX_PIXELS), "-noautorotate", "-f", demuxer, "-c:v", decoder, "-i", "input",
                  "-frames:v", "1", "-map_metadata", "-1",
                  "-vf", _filters(head.turn, part, most, head.see_through)]
        async with P.one_at_a_time(head.need):
            for quality in QUALITIES:
                res = await run_sandboxed(
                    [*before, "-q:v", str(quality), "-f", "image2pipe", "-c:v", "mjpeg", "pipe:1"],
                    allowed_bins=("ffmpeg",), timeout=SECONDS, network=False, workdir_files={"input": data})
                if res.timed_out or res.returncode != 0 or not res.stdout:
                    raise NoPicture("the picture cannot be decoded; it is damaged or too large")
                jpeg = only_picture(res.stdout)
                if len(jpeg) <= MAX_BYTES:
                    break
            else:
                raise NoPicture("the picture stays too large: ask for a part of it")
    got = P.image_size(jpeg)
    if got is None or not (0 < got[0] <= most[0] and 0 < got[1] <= most[1]):
        raise NoPicture("the picture cannot be decoded")
    w, h = head.size
    return Picture(jpeg, got[0], got[1], (h, w) if head.turn >= 5 else (w, h))


def shape(size: tuple[int, int]) -> str:
    return "landscape" if size[0] > size[1] else "portrait" if size[1] > size[0] else "square"
