"""Small previews of pictures the investigator added (docs/design/ux.md §8.3).

The picture is untrusted, so this process never decodes it: ``ffmpeg`` does, in the bubblewrap
sandbox without network, with the demuxer and decoder fixed to JPEG or PNG (the same rule as
``media.ocr``). Only its re-encoded, size-checked PNG is served. Previews live in memory only.
"""
from __future__ import annotations

import asyncio
import os
import stat
from collections import OrderedDict
from pathlib import Path

from ..core.sandbox import run_sandboxed

EDGE = 320
PREVIEW = (800, 2500)         # of evidence: large enough to read the picture of a web page
MAX_INPUT = 64 << 20
MAX_PIXELS = 60_000_000
MAX_OUTPUT = 8 << 20
CACHE = 64
CACHE_BYTES = 32 << 20

Box = tuple[int, int]
Key = tuple[str, int, int]


def image_size(data: bytes) -> tuple[int, int] | None:
    from ..modules.media.ocr import image_size as size  # loads every module: at first use only
    return size(data)


class NoThumbnail(LookupError):
    """No preview for this item (not a JPEG/PNG inside the case, too large, or not decodable)."""


def read_picture(root: Path, raw: str) -> tuple[Key, bytes]:
    """Read ``raw`` if it is a regular JPEG/PNG file directly inside ``root``."""
    path = Path(raw)
    if root.is_symlink() or path.parent != root or not path.is_absolute():
        raise NoThumbnail("not a file of this case")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as e:
        raise NoThumbnail("cannot read the file") from e
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= MAX_INPUT:
            raise NoThumbnail("not a file that can be previewed")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = fh.read(MAX_INPUT + 1)
    finally:
        os.close(fd)
    size = image_size(data)
    if size is None or len(data) > MAX_INPUT or min(size) < 1 or size[0] * size[1] > MAX_PIXELS:
        raise NoThumbnail("not a JPEG or PNG of a usable size")
    return (str(path), st.st_mtime_ns, st.st_size), data


class Thumbnails:
    def __init__(self) -> None:
        self._cache: OrderedDict[tuple[Key, Box], bytes] = OrderedDict()
        self._slots = asyncio.Semaphore(2)

    def forget(self) -> None:
        """Something was deleted: no picture of it stays in memory."""
        self._cache.clear()

    async def get(self, root: Path, raw: str, *, box: Box = (EDGE, EDGE)) -> bytes:
        async with self._slots:
            file, data = await asyncio.to_thread(read_picture, root, raw)
            key = (file, box)
            if key not in self._cache:
                self._cache[key] = await self._render(data, box)
                while len(self._cache) > CACHE or sum(map(len, self._cache.values())) > CACHE_BYTES:
                    self._cache.popitem(last=False)
            self._cache.move_to_end(key)
            return self._cache[key]

    @staticmethod
    async def _render(data: bytes, box: Box) -> bytes:
        from ..modules.media._picture import TooBig, check_size, one_at_a_time
        png = data.startswith(b"\x89PNG")
        demuxer, decoder = ("png_pipe", "png") if png else ("jpeg_pipe", "mjpeg")
        try:
            need = check_size(data, "png" if png else "jpeg")
        except TooBig as e:
            raise NoThumbnail("too big for a preview") from e
        async with one_at_a_time(need):
            res = await run_sandboxed(
                ["ffmpeg", "-nostdin", "-hide_banner", "-loglevel", "error", "-threads", "1",
                 "-protocol_whitelist", "file,pipe", "-max_pixels", str(MAX_PIXELS),
                 "-f", demuxer, "-c:v", decoder, "-i", "input", "-frames:v", "1", "-map_metadata", "-1",
                 "-vf",
                 f"scale='min({box[0]},iw)':'min({box[1]},ih)':force_original_aspect_ratio=decrease:flags=area",
                 "-pix_fmt", "rgb24", "-f", "image2pipe", "-c:v", "png", "pipe:1"],
                allowed_bins=("ffmpeg",), timeout=20.0, network=False, workdir_files={"input": data})
        size = image_size(res.stdout) if res.stdout.startswith(b"\x89PNG") else None
        if res.timed_out or res.returncode != 0 or size is None \
                or size[0] > box[0] or size[1] > box[1] or len(res.stdout) > MAX_OUTPUT:
            raise NoThumbnail("the picture could not be decoded")
        return res.stdout
