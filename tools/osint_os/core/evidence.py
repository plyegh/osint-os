"""Content-addressed evidence files: ``<case>/evidence/<aa>/<sha256>``, 0600, never overwritten."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

from .fsutil import ensure_private_dir, write_private

_SHA_RE = re.compile(r"^[0-9a-f]{64}$")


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
        """Store bytes; returns (sha256, size). Existing content is never rewritten."""
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("evidence must be bytes")
        data = bytes(data)
        if len(data) > self.max_bytes:
            raise ValueError(f"evidence larger than {self.max_bytes} bytes")
        sha = hashlib.sha256(data).hexdigest()
        path = self.path_for(sha)
        ensure_private_dir(self.root)
        if not path.exists():
            write_private(path, data, overwrite=False)
        return sha, len(data)

    def stored(self) -> list[str]:
        """The names of all files in the store."""
        return sorted(p.name for p in self.root.glob("??/*") if _SHA_RE.fullmatch(p.name))

    def verify(self, sha256: str) -> bool:
        path = self.path_for(sha256)
        if not path.is_file():
            return False
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest() == sha256.lower()
