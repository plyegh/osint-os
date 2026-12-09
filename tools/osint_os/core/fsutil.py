"""Private file-system helpers: dirs 0700, files 0600, atomic no-overwrite writes."""
from __future__ import annotations

import contextlib
import os
import tempfile
from collections.abc import Iterator
from pathlib import Path


@contextlib.contextmanager
def private_umask() -> Iterator[None]:
    """Temporarily set umask 077 (process-wide; only held while creating files)."""
    old = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(old)


def ensure_private_dir(path: Path) -> Path:
    with private_umask():
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink():
        raise PermissionError(f"refusing symlinked directory {path}")
    os.chmod(path, 0o700)
    return path


def write_private(path: Path, data: bytes, *, overwrite: bool = True) -> bool:
    """Atomically write ``data`` to ``path`` with mode 0600.

    With ``overwrite=False`` an existing file is left untouched (returns False). Uses a temp
    file in the same directory + fsync + link/rename so readers never see partial content.
    """
    ensure_private_dir(path.parent)
    with private_umask():
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        if overwrite:
            os.replace(tmp, path)
            return True
        try:
            os.link(tmp, path)          # atomic, fails if the target exists
        except FileExistsError:
            return False
        return True
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
