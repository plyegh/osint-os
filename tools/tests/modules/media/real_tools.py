"""A Context that runs the real programs in the engine's sandbox. Tests that use it are skipped where bwrap
or the program is missing.

``osint-codes`` and ``osint-c2pa`` are installed only in the image. To test them on a development machine
name a directory with two environments in ``OSINT_TEST_VENVS`` (``codes`` with zxing-cpp, ``c2pa`` with
c2pa-python, both from installer/locks): the scripts then run directly, without the sandbox.
"""
from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path

import pytest
from conftest import FakeContext

from osint_os.core import sandbox
from osint_os.core.module import BinResult
from osint_os.modules import media

SCRIPTS = {"osint-codes": ("codes", "_codes_tool.py"), "osint-c2pa": ("c2pa", "_c2pa_tool.py")}


def _direct(name: str) -> list[str] | None:
    env, script = SCRIPTS.get(name, ("", ""))
    root = os.environ.get("OSINT_TEST_VENVS")
    python = Path(root or "/nonexistent", env, "bin", "python")
    if not env or not python.exists():
        return None
    return [str(python), "-I", str(Path(media.__file__).with_name(script)), name]


def need(*names: str) -> None:
    for n in names:
        if _direct(n) is None and (sandbox.find_binary(n) is None or not sandbox.sandbox_available()
                                   or not sandbox.userns_can_be_disabled(sandbox.bwrap_path() or "")):
            pytest.skip(f"{n} or the sandbox is not usable here")


class RealContext(FakeContext):
    async def run_bin(self, argv, *, timeout=300.0, stdin=None, network=True, workdir_files=None):
        assert network is False and argv[0] in self.module_cls.requires_bins
        self.bin_calls.append({"argv": list(argv)})
        if (direct := _direct(argv[0])) is None:
            return await sandbox.run_sandboxed(argv, allowed_bins=self.module_cls.requires_bins,
                                               timeout=timeout, network=False, workdir_files=workdir_files)
        with tempfile.TemporaryDirectory() as tmp:
            for name, data in (workdir_files or {}).items():
                Path(tmp, name).write_bytes(data)
            r = subprocess.run([*direct, *argv[1:]], cwd=tmp, capture_output=True, timeout=timeout,
                               check=False)
        return BinResult(r.returncode, r.stdout, r.stderr)
