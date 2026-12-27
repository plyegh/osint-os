"""Case export: ``tar.zst`` of the case directory (consistent DB snapshot, no WAL files, no
previous exports) plus ``MANIFEST.json`` with the sha256 of every file."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import logging
import os
import re
import shutil
import subprocess  # nosec B404 - argv list only (zstd fallback)
import tarfile
import tempfile
import time
import unicodedata
from collections.abc import Iterator
from pathlib import Path
from typing import IO, TYPE_CHECKING

from .. import __version__
from .fsutil import ensure_parent_dir, held_dir, hold, private_umask

if TYPE_CHECKING:
    from .case import Case

log = logging.getLogger(__name__)
_EVIDENCE = re.compile(r"evidence/([0-9a-f]{2})/\1[0-9a-f]{62}")
_SKIP = {"exports", "case.db", "case.db-wal", "case.db-shm", "case.db-journal"}


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def allowed_name(rel: str) -> bool:
    """True for the files a case is made of: what the archive holds and what an import accepts."""
    top, _, name = rel.partition("/")
    if top in ("files", "reports"):
        return 0 < len(name.encode("utf-8", "replace")) <= 255 and name[0] != "." and not any(
            c in "/\\" or unicodedata.category(c) in ("Cc", "Cf", "Cs", "Zl", "Zp") for c in name)
    return rel == "case.db" or _EVIDENCE.fullmatch(rel) is not None


def _files(case: Case, snapshot: Path) -> list[tuple[str, Path]]:
    out = [("case.db", snapshot)]
    left_out = []
    for p in sorted(case.path.rglob("*")):
        rel = p.relative_to(case.path)
        if rel.parts[0] in _SKIP or p.is_symlink() or not p.is_file() or p.name.startswith(".tmp-"):
            continue
        if allowed_name(rel.as_posix()):
            out.append((rel.as_posix(), p))
        else:
            left_out.append(rel.as_posix())
    if left_out:
        log.warning("not in the archive, these files are no part of a case: %s", ascii(left_out[:20]))
    return out


def _write_tar(fileobj: io.BufferedIOBase | tarfile.TarFile, case: Case, files: list[tuple[str, Path]],
               manifest: bytes) -> None:
    tar = fileobj if isinstance(fileobj, tarfile.TarFile) else tarfile.open(fileobj=fileobj, mode="w|")
    tar.dereference = True      # a hard link is written as the file it is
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


@contextlib.contextmanager
def new_file(out: Path, case: Case) -> Iterator[IO[bytes]]:
    """A file that appears at ``out`` when complete: mode 0600, never overwrites. It is written to a
    fresh temp file next to ``out`` (mkstemp: O_CREAT|O_EXCL) and then hard-linked into place."""
    ensure_parent_dir(out, within=case.path)
    with private_umask():
        fd, part_name = tempfile.mkstemp(dir=out.parent, prefix=".tmp-export-")
    part = Path(part_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            os.fchmod(fh.fileno(), 0o600)
            hold(fh.fileno())
            yield fh
            fh.flush()
            os.fsync(fh.fileno())
        _publish(part, out)
    finally:
        with contextlib.suppress(FileNotFoundError):
            part.unlink()


def output_path(case: Case, out: Path, suffix: str) -> Path:
    out = Path(out).absolute()   # never let a path look like a zstd option
    if out.is_dir():
        out = out / f"{case.name}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}{suffix}"
    if out.exists() or out.is_symlink():
        raise FileExistsError(f"{out} exists")
    return out


def export_case(case: Case, out: Path) -> Path:
    out = output_path(case, out, ".tar.zst")
    with held_dir("osint-export-") as tmp:
        snapshot = tmp / "case.db"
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
        with new_file(out, case) as fh:
            if zstd is not None:
                with tarfile.open(fileobj=fh, mode="w:zst") as tar:  # type: ignore[call-overload]
                    _write_tar(tar, case, files, manifest)
            else:
                plain = tmp / "case.tar"
                with private_umask(), plain.open("wb") as pfh:
                    _write_tar(pfh, case, files, manifest)
                try:
                    subprocess.run([binary, "-q", "-19", "-c", "--", str(plain)],  # nosec B603
                                   check=True, stdin=subprocess.DEVNULL, stdout=fh, timeout=3600)
                except subprocess.SubprocessError as e:
                    raise RuntimeError("the archive could not be written; is the disk full?") from e
    return out
