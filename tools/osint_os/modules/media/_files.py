"""Local-file access for media modules.

The Context has no file API yet, so media modules read the analyst-supplied file named by
``entity.attrs["path"]`` themselves — read-only, size-capped, regular files only, never
special filesystems. Files are never uploaded anywhere; they are only hashed locally or handed
to a sandboxed tool via ``run_bin(workdir_files=...)`` with networking disabled.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Iterator
from pathlib import Path

from ...core.entities import Entity
from ...core.module import ModuleError

_FORBIDDEN_PREFIXES = ("/proc/", "/sys/", "/dev/", "/run/")


def input_path(entity: Entity, max_bytes: int) -> tuple[Path, int]:
    raw = entity.attrs.get("path")
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        raise ModuleError("entity has no local file path (attrs['path'])", code="bad_input")
    p = Path(os.path.realpath(os.path.expanduser(raw)))
    if not p.is_absolute() or str(p).startswith(_FORBIDDEN_PREFIXES):
        raise ModuleError("refusing to read this path", code="bad_input")
    try:
        st = p.stat()
    except OSError as e:
        raise ModuleError(f"cannot access file: {e.strerror}", code="bad_input") from e
    if not stat.S_ISREG(st.st_mode):
        raise ModuleError("not a regular file", code="bad_input")
    if st.st_size > max_bytes:
        raise ModuleError(f"file too large ({st.st_size} bytes > {max_bytes})", code="bad_input")
    return p, st.st_size


def iter_chunks(path: Path, max_bytes: int, chunk: int = 1 << 20) -> Iterator[bytes]:
    total = 0
    with open(path, "rb") as fh:
        while block := fh.read(chunk):
            total += len(block)
            if total > max_bytes:
                raise ModuleError("file grew beyond the size limit while reading", code="bad_input")
            yield block


def read_all(path: Path, max_bytes: int) -> bytes:
    return b"".join(iter_chunks(path, max_bytes))


def safe_suffix(path: Path) -> str:
    suf = path.suffix.lower()
    return suf if 1 < len(suf) <= 8 and suf[1:].isalnum() else ""
