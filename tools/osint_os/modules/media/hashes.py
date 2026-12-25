"""media.hashes — MD5 / SHA-1 / SHA-256 of a local file (offline, nothing leaves the machine).

A picture also gets a 64-bit difference hash (``dhash``, ``_picture.py``) from a 9x8 grey copy made by the
sandboxed ffmpeg. Pictures of the case at a distance of at most 6 are linked as "looks alike": copies that
were resized, compressed again or slightly cropped. It compares brightness, it does not recognise anyone.
"""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import AsyncIterator
from pathlib import Path

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import mk, opt_int, rel
from ._files import input_path, iter_chunks, read_all
from ._picture import KINDS, MAX_BYTES, TooBig, alike, known_pictures, picture_hash, picture_kind

DEFAULT_MAX = 4 * 1024**3


def file_hashes(path: Path, max_bytes: int) -> tuple[dict[str, str], int]:
    hs = {
        "md5": hashlib.md5(usedforsecurity=False),
        "sha1": hashlib.sha1(usedforsecurity=False),
        "sha256": hashlib.sha256(),
    }
    size = 0
    for block in iter_chunks(path, max_bytes):
        size += len(block)
        for h in hs.values():
            h.update(block)
    return {k: h.hexdigest() for k, h in hs.items()}, size


class FileHashes(Module):
    name = "media.hashes"
    title = "File hashes"
    title_ko = "파일 해시"
    description = ("MD5, SHA-1 and SHA-256 of a local file or image (computed locally) for pivoting; also "
                   "finds pictures of this case that look alike.")
    description_ko = ("파일이나 이미지의 MD5, SHA-1, SHA-256을 이 컴퓨터에서 계산하고, 이 케이스에서 비슷해 "
                      "보이는 사진을 찾습니다.")
    category = "media"
    input_types = frozenset({"file", "image"})
    output_types = frozenset({"hash"})
    level = "passive"
    hosts = ()
    requires_bins = ("ffmpeg",)
    timeout = 300.0
    catalog_refs = ()

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        max_bytes = opt_int(ctx, n, "max_bytes", DEFAULT_MAX, 1, 64 * 1024**3)
        path, _ = input_path(entity, max_bytes)
        digests, size = await asyncio.to_thread(file_hashes, path, max_bytes)
        upd = mk(
            entity.type,
            entity.value,
            n,
            size=size,
            md5=digests["md5"],
            sha1=digests["sha1"],
            sha256=digests["sha256"],
        )
        if upd:
            yield upd
        for algo, hexd in digests.items():
            h = mk("hash", hexd, n, algorithm=algo)
            if h:
                yield h
                yield rel(h, entity, "derived_from", n, algorithm=algo)
        try:
            looks = await self._looks(ctx, path, size)
        except TooBig as e:             # the hashes above still stand
            yield e.note
            return
        if not looks and entity.attrs.get("dhash") and (upd := mk(entity.type, entity.value, n)):
            upd.attrs["dhash"] = None       # an import said otherwise
            yield upd
        if looks:
            upd = mk(entity.type, entity.value, n, dhash=looks)
            if upd:
                yield upd
            for f in alike(entity, looks, known_pictures(ctx), n):
                yield f

    async def _looks(self, ctx: Context, path: Path, size: int) -> str | None:
        """The difference hash of a picture; without one the hashes above still stand."""
        if not 0 < size <= MAX_BYTES:
            return None
        with open(path, "rb") as fh:
            kind = picture_kind(fh.read(16))
        if kind not in KINDS:
            return None
        try:
            return await picture_hash(ctx, await asyncio.to_thread(read_all, path, MAX_BYTES), kind)
        except TooBig:
            raise
        except ModuleError as e:
            ctx.log("warning", f"not compared with other pictures: {e}")
            return None
