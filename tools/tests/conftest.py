"""Shared fixtures: isolated HOME / config / cases dir, offline config (no proxy)."""
from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from osint_os.config import Config, load_config
from osint_os.core import ratelimit


@pytest.fixture(autouse=True)
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "home" / ".config"))
    monkeypatch.setenv("OSINT_CASES_DIR", str(tmp_path / "cases"))
    for var in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "DISPLAY", "WAYLAND_DISPLAY",
                "OSINT_DEV_NO_SANDBOX"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "runtime"))
    monkeypatch.setattr(ratelimit, "PROCESS_BUCKETS", {})       # shared by all runs of one process
    return tmp_path


@pytest.fixture
def cfg() -> Config:
    return dataclasses.replace(load_config([]), proxy="", net_mode="direct", rate_per_host=1000.0)
