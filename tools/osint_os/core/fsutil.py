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


def _start_ticks(pid: int) -> int | None:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="ascii", errors="replace")
        return int(raw.rpartition(")")[2].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def boot_and_start() -> tuple[str, int]:
    """(boot id, start time of this process): with the pid these name a process for good."""
    try:
        boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    except OSError:
        boot = ""
    return boot, _start_ticks(os.getpid()) or 0


def pid_namespace() -> int:
    """Inode of our PID namespace (0 when unknown): a pid means nothing in another one."""
    try:
        return os.stat("/proc/self/ns/pid").st_ino
    except OSError:
        return 0


def process_alive(pid: int, start: int) -> bool:
    """True if ``pid`` still is the process that began at ``start`` (pids are used again)."""
    return start != 0 and _start_ticks(pid) == start


def _make_dirs(path: Path, within: Path | None) -> None:
    """``within``: the folder of a case. It is never made again: somebody may have deleted the case while its
    report or export was written (FileNotFoundError then)."""
    with private_umask():
        if within is None or not path.is_relative_to(within):
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
            return
        for part in path.relative_to(within).parts:
            within = within / part
            within.mkdir(mode=0o700, exist_ok=True)


def ensure_private_dir(path: Path, *, within: Path | None = None) -> Path:
    _make_dirs(path, within)
    if path.is_symlink():
        raise PermissionError(f"refusing symlinked directory {path}")
    os.chmod(path, 0o700)
    return path


def ensure_parent_dir(path: Path, *, within: Path | None = None) -> Path:
    """Create the missing parent directories of ``path`` with mode 0700.

    Existing directories are left as they are: an output path chosen by the user (``/tmp``,
    ``~/Desktop``) must not have its permissions changed. The file itself is written 0600.
    """
    parent = path.parent
    if not parent.is_dir():
        _make_dirs(parent, within)
    return parent


def write_private(path: Path, data: bytes, *, overwrite: bool = True, within: Path | None = None) -> bool:
    """Atomically write ``data`` to ``path`` with mode 0600.

    With ``overwrite=False`` an existing file is left untouched (returns False). Uses a temp
    file in the same directory + fsync + link/rename so readers never see partial content.
    Missing parent directories are created 0700; existing ones are not modified.
    """
    ensure_parent_dir(path, within=within)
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
