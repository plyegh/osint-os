from __future__ import annotations

import hashlib
import io
import json
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

from osint_os.core.case import Case


@pytest.mark.skipif(shutil.which("zstd") is None, reason="zstd binary missing")
def test_export_manifest(tmp_path: Path, cfg) -> None:
    with Case.create(tmp_path / "cases", "exp", config=cfg) as c:
        sha, _ = c.files.put(b"evidence")
        out = c.export(tmp_path / "x.tar.zst")
        with pytest.raises(FileExistsError):
            c.export(tmp_path / "x.tar.zst")
    assert oct(out.stat().st_mode & 0o777) == "0o600"
    raw = subprocess.run(["zstd", "-dc", str(out)], capture_output=True, check=True).stdout
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
        names = tar.getnames()
        manifest = json.loads(tar.extractfile("exp/MANIFEST.json").read())
        for rel, digest in manifest["files"].items():
            assert hashlib.sha256(tar.extractfile(f"exp/{rel}").read()).hexdigest() == digest
    assert f"exp/evidence/{sha[:2]}/{sha}" in names and "exp/case.db" in names
    assert not any(n.endswith(("-wal", "-shm")) or "/exports/" in n for n in names)


def test_export_refuses_planted_dangling_symlink(tmp_path: Path, cfg) -> None:
    """Review L-4: a dangling symlink at the output path must not be followed."""
    target = tmp_path / "victim" / "authorized_keys"
    target.parent.mkdir()
    link = tmp_path / "out.tar.zst"
    link.symlink_to(target)
    with Case.create(tmp_path / "cases", "exp", config=cfg) as c, pytest.raises(FileExistsError):
        c.export(link)
    assert not target.exists() and link.is_symlink()


def test_publish_never_follows_symlink_race(tmp_path: Path) -> None:
    """Symlink planted after the existence check (race): the hard-link publish refuses it."""
    from osint_os.core.export import _publish
    part = tmp_path / ".tmp-export-x"
    part.write_bytes(b"data")
    target = tmp_path / "victim"
    out = tmp_path / "out.tar.zst"
    out.symlink_to(target)
    with pytest.raises(FileExistsError):
        _publish(part, out)
    assert not target.exists()
    out.unlink()
    _publish(part, out)
    assert out.read_bytes() == b"data" and not out.is_symlink()


@pytest.mark.skipif(shutil.which("zstd") is None, reason="zstd binary missing")
def test_export_leaves_no_temp_files(tmp_path: Path, cfg) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()
    with Case.create(tmp_path / "cases", "exp", config=cfg) as c:
        out = c.export(dest)
    assert [p.name for p in dest.iterdir()] == [out.name]
    assert oct(out.stat().st_mode & 0o777) == "0o600"
