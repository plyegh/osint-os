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
