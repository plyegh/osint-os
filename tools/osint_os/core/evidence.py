"""Content-addressed evidence files: ``<case>/evidence/<aa>/<sha256>``, 0600. A file with the
right content is never written again."""
from __future__ import annotations

import hashlib
import os
import re
import stat
from functools import lru_cache
from pathlib import Path

from .fsutil import ensure_private_dir, write_private

_SHA_RE = re.compile(r"^[0-9a-f]{64}$")


@lru_cache(maxsize=4096)
def _digest(path: str, *_as_it_was: int) -> str:
    """SHA-256 of a file; read again as soon as its size, times or inode are others."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


class EvidenceFiles:
    def __init__(self, root: Path, max_bytes: int) -> None:
        self.root = root
        self.max_bytes = max_bytes

    def path_for(self, sha256: str) -> Path:
        sha = sha256.lower()
        if not _SHA_RE.fullmatch(sha):
            raise ValueError("invalid sha256")
        return self.root / sha[:2] / sha

    def put(self, data: bytes) -> tuple[str, int]:
        """Store bytes; returns (sha256, size). A file with this name and other content is replaced."""
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("evidence must be bytes")
        data = bytes(data)
        if len(data) > self.max_bytes:
            raise ValueError(f"evidence larger than {self.max_bytes} bytes")
        sha = hashlib.sha256(data).hexdigest()
        path = self.path_for(sha)
        ensure_private_dir(self.root, within=self.root.parent)
        if not self.verify(sha):
            write_private(path, data, within=self.root.parent)
        return sha, len(data)

    def state(self, sha256: str) -> str:
        """``ok`` | ``missing`` (or not readable) | ``changed``"""
        try:
            return "ok" if self.verify(sha256) else "changed" if self.path_for(sha256).exists() else "missing"
        except OSError:
            return "missing"

    def stored(self) -> list[str]:
        """The names of all files in the store."""
        return sorted(p.name for p in self.root.glob("??/*") if _SHA_RE.fullmatch(p.name))

    def unchanged(self, sha256: str) -> bool:
        """``verify`` for the same file again and again (previews): the result holds while the file system
        reports no change. No links."""
        path = self.path_for(sha256)
        try:
            st = os.lstat(path)
            return stat.S_ISREG(st.st_mode) and sha256.lower() == _digest(
                str(path), st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino, st.st_dev)
        except OSError:
            return False

    def verify(self, sha256: str) -> bool:
        path = self.path_for(sha256)
        if not path.is_file():
            return False
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest() == sha256.lower()
