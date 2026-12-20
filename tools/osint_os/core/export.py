"""Case export: ``tar.zst`` of the case directory (consistent DB snapshot, no WAL files, no
previous exports) plus ``MANIFEST.json`` with the sha256 of every file."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess  # nosec B404 - argv list only (zstd fallback)
import tarfile
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING

from .. import __version__
from .fsutil import ensure_parent_dir, private_umask

if TYPE_CHECKING:
    from .case import Case

_SKIP = {"exports", "case.db", "case.db-wal", "case.db-shm", "case.db-journal"}


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _files(case: Case, snapshot: Path) -> list[tuple[str, Path]]:
    out = [("case.db", snapshot)]
    for p in sorted(case.path.rglob("*")):
        rel = p.relative_to(case.path)
        if rel.parts[0] in _SKIP or p.is_symlink() or not p.is_file() or p.name.startswith(".tmp-"):
            continue
        out.append((rel.as_posix(), p))
    return out


def _write_tar(fileobj: io.BufferedIOBase | tarfile.TarFile, case: Case, files: list[tuple[str, Path]],
               manifest: bytes) -> None:
    tar = fileobj if isinstance(fileobj, tarfile.TarFile) else tarfile.open(fileobj=fileobj, mode="w|")
    try:
        info = tarfile.TarInfo(f"{case.name}/MANIFEST.json")
        info.size, info.mtime, info.mode = len(manifest), int(time.time()), 0o600
        tar.addfile(info, io.BytesIO(manifest))
        for rel, path in files:
            ti = tar.gettarinfo(str(path), arcname=f"{case.name}/{rel}")
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = ""
            with path.open("rb") as fh:
                tar.addfile(ti, fh)
    finally:
        tar.close()


def _publish(tmp: Path, out: Path) -> None:
    """Hard-link the finished temp file to ``out``: atomic, never overwrites and never follows
    a (possibly dangling, planted) symlink at ``out``."""
    try:
        os.link(tmp, out, follow_symlinks=False)
    except FileExistsError as e:
        raise FileExistsError(f"{out} exists") from e
    except OSError:
        # File systems without hard links (FAT/exFAT USB sticks): rename(2) also never follows
        # a symlink at the destination (it would replace the link itself).
        if out.exists() or out.is_symlink():
            raise FileExistsError(f"{out} exists") from None
        os.rename(tmp, out)


def export_case(case: Case, out: Path) -> Path:
    out = Path(out).absolute()   # never let a path look like a zstd option
    if out.is_dir():
        out = out / f"{case.name}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.tar.zst"
    if out.exists() or out.is_symlink():
        raise FileExistsError(f"{out} exists")
    ensure_parent_dir(out)
    with tempfile.TemporaryDirectory(prefix="osint-export-") as tmp:
        snapshot = Path(tmp) / "case.db"
        case.store.backup(snapshot)
        files = _files(case, snapshot)
        manifest = json.dumps({"case": case.name, "engine": f"osint-os {__version__}",
                               "created": time.time(), "algorithm": "sha256",
                               "files": {rel: _sha256(p) for rel, p in files}},
                              indent=2, sort_keys=True).encode("utf-8")
        try:
            from compression import zstd  # type: ignore[import-not-found]  # Python >= 3.14
        except ImportError:
            zstd = None
        binary = None if zstd is not None else shutil.which("zstd")
        if zstd is None and binary is None:
            raise RuntimeError("zstd is required for export (Python < 3.14 and no zstd binary)")
        # Output goes to a fresh temp file next to ``out`` (mkstemp: O_CREAT|O_EXCL, 0600), is
        # fchmod'ed through its fd and then hard-linked into place.
        with private_umask():
            fd, part_name = tempfile.mkstemp(dir=out.parent, prefix=".tmp-export-")
        part = Path(part_name)
        try:
            with os.fdopen(fd, "wb") as fh:
                os.fchmod(fh.fileno(), 0o600)
                if zstd is not None:
                    with tarfile.open(fileobj=fh, mode="w:zst") as tar:  # type: ignore[call-overload]
                        _write_tar(tar, case, files, manifest)
                else:
                    plain = Path(tmp) / "case.tar"
                    with private_umask(), plain.open("wb") as pfh:
                        _write_tar(pfh, case, files, manifest)
                    fh.flush()
                    subprocess.run([binary, "-q", "-19", "-c", "--", str(plain)],  # nosec B603
                                   check=True, stdin=subprocess.DEVNULL, stdout=fh, timeout=3600)
                fh.flush()
                os.fsync(fh.fileno())
            _publish(part, out)
        finally:
            with contextlib.suppress(FileNotFoundError):
                part.unlink()
    return out
