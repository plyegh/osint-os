"""Private file-system helpers: dirs 0700, files 0600, atomic no-overwrite writes."""
from __future__ import annotations

import contextlib
import fcntl
import os
import shutil
import stat
import tempfile
import threading
import time
from collections.abc import Iterable, Iterator
from pathlib import Path


class _Umask:
    """The umask belongs to the whole process: the first thread sets it, the last one restores it."""

    lock = threading.Lock()
    users = 0
    old = 0


@contextlib.contextmanager
def private_umask() -> Iterator[None]:
    """Temporarily set umask 077 (process-wide; only held while creating files)."""
    with _Umask.lock:
        if _Umask.users == 0:
            _Umask.old = os.umask(0o077)
        _Umask.users += 1
    try:
        yield
    finally:
        with _Umask.lock:
            _Umask.users -= 1
            if _Umask.users == 0:
                os.umask(_Umask.old)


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


def hold(fd: int) -> None:
    """Mark a temporary file or folder as in use, as long as ``fd`` is open."""
    with contextlib.suppress(OSError):              # a file system without locks
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


@contextlib.contextmanager
def held_dir(prefix: str) -> Iterator[Path]:
    """A private temporary folder that ``remove_old`` of another program leaves alone."""
    with tempfile.TemporaryDirectory(prefix=prefix) as name:
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            hold(fd)
            yield Path(name)
        finally:
            os.close(fd)


def remove_old(paths: Iterable[Path], age: float) -> None:
    """Remove temporary files and folders that a killed program has left: our own ones that are older than
    ``age`` seconds and held by nobody."""
    for p in paths:
        with contextlib.suppress(OSError):
            st = p.lstat()
            if st.st_uid != os.geteuid() or time.time() - st.st_mtime < age or not (
                    stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
                continue
            fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                if stat.S_ISDIR(st.st_mode):
                    shutil.rmtree(p)
                else:
                    p.unlink()
            finally:
                os.close(fd)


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
            hold(fh.fileno())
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
