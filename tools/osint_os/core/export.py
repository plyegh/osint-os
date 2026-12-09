"""Case export: ``tar.zst`` of the case directory (consistent DB snapshot, no WAL files, no
previous exports) plus ``MANIFEST.json`` with the sha256 of every file."""
from __future__ import annotations

import hashlib
import io
import json
import shutil
import subprocess  # nosec B404 - argv list only (zstd fallback)
import tarfile
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING

from .. import __version__
from .fsutil import ensure_private_dir, private_umask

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


def export_case(case: Case, out: Path) -> Path:
    out = Path(out).absolute()   # never let a path look like a zstd option
    if out.is_dir():
        out = out / f"{case.name}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.tar.zst"
    if out.exists():
        raise FileExistsError(f"{out} exists")
    ensure_private_dir(out.parent)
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
        with private_umask():
            if zstd is not None:
                with tarfile.open(out, mode="w:zst") as tar:  # type: ignore[call-overload]
                    _write_tar(tar, case, files, manifest)
            else:
                binary = shutil.which("zstd")
                if binary is None:
                    raise RuntimeError("zstd is required for export (Python < 3.14 and no zstd binary)")
                plain = Path(tmp) / "case.tar"
                with plain.open("wb") as fh:
                    _write_tar(fh, case, files, manifest)
                subprocess.run([binary, "-q", "-19", "-o", str(out), str(plain)],  # nosec B603
                               check=True, stdin=subprocess.DEVNULL, timeout=3600)
    out.chmod(0o600)
    return out
